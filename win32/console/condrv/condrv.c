/*++

Copyright (c) 2026  Dr. Chang Liu, PhD.

Module Name:

    condrv.c

Abstract:

    Console device objects and in-process console host integration.

--*/

#include <ntddk.h>
#include <condrvhost.h>
#include <conhost.h>

#define CONDRV_TAG 'vDdC'
#define CONDRV_INPUT_BUFFER_SIZE 4096

#define IOCTL_CONDRV_READ_CONSOLE \
    CTL_CODE(FILE_DEVICE_CONSOLE, 10, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_CONDRV_READ_FILE \
    CTL_CODE(FILE_DEVICE_CONSOLE, 11, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_CONDRV_READ_INPUT \
    CTL_CODE(FILE_DEVICE_CONSOLE, 12, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_CONDRV_CTRL_EVENT \
    CTL_CODE(FILE_DEVICE_CONSOLE, 19, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CONDRV_FLUSH \
    CTL_CODE(FILE_DEVICE_CONSOLE, 21, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CONDRV_READ_CONSOLE_CONTROL \
    CTL_CODE(FILE_DEVICE_CONSOLE, 24, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_CONDRV_WRITE_CONSOLE \
    CTL_CODE(FILE_DEVICE_CONSOLE, 30, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_CONDRV_WRITE_FILE \
    CTL_CODE(FILE_DEVICE_CONSOLE, 31, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_CONDRV_ACTIVATE \
    CTL_CODE(FILE_DEVICE_CONSOLE, 36, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_CONDRV_SETUP_INPUT \
    CTL_CODE(FILE_DEVICE_CONSOLE, 60, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CONDRV_INIT_OUTPUT CTL_CODE(FILE_DEVICE_CONSOLE, 90, METHOD_BUFFERED, 0)
#define IOCTL_CONDRV_CLOSE_OUTPUT CTL_CODE(FILE_DEVICE_CONSOLE, 91, METHOD_BUFFERED, 0)

typedef enum _CONDRV_FILE_TYPE {
    ConDrvFileServer = 1,
    ConDrvFileConsole,
    ConDrvFileScreen,
    ConDrvFileInput,
    ConDrvFileOutput,
    ConDrvFileConnection
} CONDRV_FILE_TYPE;

typedef struct _CONDRV_CONSOLE CONDRV_CONSOLE, *PCONDRV_CONSOLE;
typedef struct _CONDRV_SCREEN CONDRV_SCREEN, *PCONDRV_SCREEN;
typedef struct _CONDRV_CLIENT CONDRV_CLIENT, *PCONDRV_CLIENT;

struct _CONDRV_SCREEN {
    LONG RefCount;
    ULONG Id;
    PCONDRV_CONSOLE Console;
    LIST_ENTRY Entry;
};

struct _CONDRV_CLIENT {
    LONG RefCount;
    ULONG Id;
    PCONDRV_CONSOLE Console;
    PFILE_OBJECT Connection;
    ULONGLONG CtrlRoutine;
    ULONG GroupId;
    LIST_ENTRY Entry;
};

typedef struct _CONDRV_WAIT {
    LIST_ENTRY Entry;
    PIRP Irp;
    PFILE_OBJECT FileObject;
    PVOID Buffer;
    ULONG Length;
} CONDRV_WAIT, *PCONDRV_WAIT;

struct _CONDRV_CONSOLE {
    LONG RefCount;
    ULONG Id;
    PCONDRV_SCREEN Active;
    ULONG LastScreenId;
    LIST_ENTRY Screens;
    LIST_ENTRY Clients;
    LIST_ENTRY ReadWaiters;
    KEVENT InputEvent;
    UCHAR InputBuffer[CONDRV_INPUT_BUFFER_SIZE];
    ULONG InputHead;
    ULONG InputTail;
    ULONG InputCount;
};

typedef struct _CONDRV_FILE {
    CONDRV_FILE_TYPE Type;
    PFILE_OBJECT FileObject;
    PCONDRV_CONSOLE Console;
    PCONDRV_SCREEN Screen;
    PCONDRV_CLIENT Client;
} CONDRV_FILE, *PCONDRV_FILE;

typedef struct _CONDRV_HOST {
    PDEVICE_OBJECT DeviceObject;
    PIO_WORKITEM InputWorkItem;
    PCONDRV_CONSOLE DefaultConsole;
    ULONG NextClientId;
    ULONG NextConsoleId;
} CONDRV_HOST, *PCONDRV_HOST;

static CONDRV_HOST ConDrvHost;
static CONHOST_OPERATIONS ConhostOperations;

static const UNICODE_STRING ConDrvNameServer = RTL_CONSTANT_STRING(L"\\Server");
static const UNICODE_STRING ConDrvNameConnection = RTL_CONSTANT_STRING(L"\\Connection");
static const UNICODE_STRING ConDrvNameInput = RTL_CONSTANT_STRING(L"\\Input");
static const UNICODE_STRING ConDrvNameOutput = RTL_CONSTANT_STRING(L"\\Output");
static const UNICODE_STRING ConDrvNameCurrentIn = RTL_CONSTANT_STRING(L"\\CurrentIn");
static const UNICODE_STRING ConDrvNameCurrentOut = RTL_CONSTANT_STRING(L"\\CurrentOut");
static const UNICODE_STRING ConDrvNameScreenBuffer = RTL_CONSTANT_STRING(L"\\ScreenBuffe"
									 L"r");
static const UNICODE_STRING ConDrvNameConsole = RTL_CONSTANT_STRING(L"\\Console");
static const UNICODE_STRING ConDrvNameRoot = RTL_CONSTANT_STRING(L"\\");
static const UNICODE_STRING ConDrvNameReference = RTL_CONSTANT_STRING(L"Reference");

static NTSTATUS ConDrvCompleteDispatch(IN OUT PIRP Irp, IN NTSTATUS Status)
{
    if (Status != STATUS_PENDING) {
	Irp->IoStatus.Status = Status;
	if (NT_ERROR(Status))
	    Irp->IoStatus.Information = 0;
	IoCompleteRequest(Irp, IO_NO_INCREMENT);
    }
    return Status;
}

static BOOLEAN ConDrvNameIs(IN PCUNICODE_STRING Name, IN PCUNICODE_STRING Expected)
{
    return RtlEqualUnicodeString(Name, Expected, TRUE);
}

static PCONDRV_FILE ConDrvFileFromObject(IN PFILE_OBJECT FileObject)
{
    return FileObject ? FileObject->FsContext : NULL;
}

static ULONG ConDrvReadInputBuffer(IN OUT PCONDRV_CONSOLE Console, OUT PVOID Buffer,
				   IN ULONG Length)
{
    PUCHAR Bytes = Buffer;
    ULONG Count = min(Length, Console->InputCount);
    ULONG Index;

    for (Index = 0; Index < Count; Index++) {
	Bytes[Index] = Console->InputBuffer[Console->InputHead];
	Console->InputHead = (Console->InputHead + 1) % CONDRV_INPUT_BUFFER_SIZE;
    }
    Console->InputCount -= Count;
    return Count;
}

static VOID ConDrvWriteInputBuffer(IN OUT PCONDRV_CONSOLE Console, IN const UCHAR *Buffer,
				   IN ULONG Length)
{
    ULONG Index;

    for (Index = 0; Index < Length; Index++) {
	if (Console->InputCount == CONDRV_INPUT_BUFFER_SIZE)
	    break;
	Console->InputBuffer[Console->InputTail] = Buffer[Index];
	Console->InputTail = (Console->InputTail + 1) % CONDRV_INPUT_BUFFER_SIZE;
	Console->InputCount++;
    }
}

static VOID ConDrvDrainWaiters(IN OUT PCONDRV_CONSOLE Console)
{
    while (Console->InputCount && !IsListEmpty(&Console->ReadWaiters)) {
	PCONDRV_WAIT Wait = CONTAINING_RECORD(RemoveHeadList(&Console->ReadWaiters),
					      CONDRV_WAIT, Entry);
	ULONG Count = ConDrvReadInputBuffer(Console, Wait->Buffer, Wait->Length);

	Wait->Irp->IoStatus.Status = STATUS_SUCCESS;
	Wait->Irp->IoStatus.Information = Count;
	IoCompleteRequest(Wait->Irp, IO_NO_INCREMENT);
	ExFreePoolWithTag(Wait, CONDRV_TAG);
    }
    if (Console->InputCount)
	KeSetEvent(&Console->InputEvent);
    else
	KeClearEvent(&Console->InputEvent);
}

static NTSTATUS ConDrvQueueReadWait(IN OUT PCONDRV_FILE File, IN OUT PIRP Irp,
				    OUT PVOID Buffer, IN ULONG Length)
{
    PCONDRV_WAIT Wait;

    Wait = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Wait), CONDRV_TAG);
    if (!Wait)
	return STATUS_NO_MEMORY;
    RtlZeroMemory(Wait, sizeof(*Wait));
    Wait->Irp = Irp;
    Wait->FileObject = File->FileObject;
    Wait->Buffer = Buffer;
    Wait->Length = Length;
    InsertTailList(&File->Console->ReadWaiters, &Wait->Entry);
    IoMarkIrpPending(Irp);
    return STATUS_PENDING;
}

static NTSTATUS ConDrvRead(IN OUT PCONDRV_FILE File, IN OUT PIRP Irp, OUT PVOID Buffer,
			   IN ULONG Length)
{
    if (!File->Console)
	return STATUS_INVALID_HANDLE;
    if (!Length)
	return STATUS_SUCCESS;
    if (File->Console->InputCount) {
	ULONG Count = ConDrvReadInputBuffer(File->Console, Buffer, Length);

	Irp->IoStatus.Information = Count;
	if (!File->Console->InputCount)
	    KeClearEvent(&File->Console->InputEvent);
	return STATUS_SUCCESS;
    }
    return ConDrvQueueReadWait(File, Irp, Buffer, Length);
}

static VOID ConDrvInjectInput(IN PVOID Host, IN const UCHAR *Buffer, IN ULONG Length)
{
    PCONDRV_HOST DrvHost = Host;

    if (!DrvHost || !DrvHost->DefaultConsole)
	return;
    ConDrvWriteInputBuffer(DrvHost->DefaultConsole, Buffer, Length);
    ConDrvDrainWaiters(DrvHost->DefaultConsole);
}

static PCONDRV_SCREEN ConDrvCreateScreen(IN OUT PCONDRV_CONSOLE Console)
{
    PCONDRV_SCREEN Screen;

    if (Console->LastScreenId == MAXULONG)
	return NULL;
    Screen = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Screen), CONDRV_TAG);
    if (!Screen)
	return NULL;
    RtlZeroMemory(Screen, sizeof(*Screen));
    Screen->RefCount = 1;
    Screen->Id = ++Console->LastScreenId;
    Screen->Console = Console;
    InsertTailList(&Console->Screens, &Screen->Entry);
    return Screen;
}

static VOID ConDrvDereferenceScreen(IN OUT PCONDRV_SCREEN Screen)
{
    if (--Screen->RefCount)
	return;
    if (Screen->Console && Screen->Console->Active == Screen)
	Screen->Console->Active = NULL;
    RemoveEntryList(&Screen->Entry);
    ExFreePoolWithTag(Screen, CONDRV_TAG);
}

static VOID ConDrvSetActive(IN OUT PCONDRV_CONSOLE Console, IN OUT PCONDRV_SCREEN Screen)
{
    PCONDRV_SCREEN Old = Console->Active;

    if (Old == Screen)
	return;
    Screen->RefCount++;
    Console->Active = Screen;
    if (Old)
	ConDrvDereferenceScreen(Old);
}

static PCONDRV_CONSOLE ConDrvCreateConsole(VOID)
{
    PCONDRV_CONSOLE Console;
    PCONDRV_SCREEN Screen;

    Console = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Console), CONDRV_TAG);
    if (!Console)
	return NULL;
    RtlZeroMemory(Console, sizeof(*Console));
    Console->RefCount = 1;
    Console->Id = ++ConDrvHost.NextConsoleId;
    InitializeListHead(&Console->Screens);
    InitializeListHead(&Console->Clients);
    InitializeListHead(&Console->ReadWaiters);
    KeInitializeEvent(&Console->InputEvent, NotificationEvent, FALSE);
    Screen = ConDrvCreateScreen(Console);
    if (!Screen) {
	ExFreePoolWithTag(Console, CONDRV_TAG);
	return NULL;
    }
    Console->Active = Screen;
    return Console;
}

static VOID ConDrvDestroyConsole(IN OUT PCONDRV_CONSOLE Console)
{
    while (!IsListEmpty(&Console->ReadWaiters)) {
	PCONDRV_WAIT Wait = CONTAINING_RECORD(RemoveHeadList(&Console->ReadWaiters),
					      CONDRV_WAIT, Entry);

	Wait->Irp->IoStatus.Status = STATUS_CANCELLED;
	Wait->Irp->IoStatus.Information = 0;
	IoCompleteRequest(Wait->Irp, IO_NO_INCREMENT);
	ExFreePoolWithTag(Wait, CONDRV_TAG);
    }
    while (!IsListEmpty(&Console->Screens)) {
	PCONDRV_SCREEN Screen = CONTAINING_RECORD(RemoveHeadList(&Console->Screens),
						  CONDRV_SCREEN, Entry);

	Screen->Console = NULL;
	ExFreePoolWithTag(Screen, CONDRV_TAG);
    }
    Console->Active = NULL;
    ExFreePoolWithTag(Console, CONDRV_TAG);
}

static VOID ConDrvDereferenceConsole(IN OUT PCONDRV_CONSOLE Console)
{
    if (--Console->RefCount)
	return;
    if (ConDrvHost.DefaultConsole == Console)
	ConDrvHost.DefaultConsole = NULL;
    ConDrvDestroyConsole(Console);
}

static PCONDRV_CONSOLE ConDrvGetDefaultConsole(VOID)
{
    if (!ConDrvHost.DefaultConsole)
	ConDrvHost.DefaultConsole = ConDrvCreateConsole();
    return ConDrvHost.DefaultConsole;
}

static PCONDRV_CLIENT ConDrvCreateClient(IN OUT PCONDRV_CONSOLE Console,
					 IN OPTIONAL PFILE_OBJECT Connection)
{
    PCONDRV_CLIENT Client;

    Client = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Client), CONDRV_TAG);
    if (!Client)
	return NULL;
    RtlZeroMemory(Client, sizeof(*Client));
    Client->RefCount = 1;
    Client->Id = ++ConDrvHost.NextClientId;
    Client->Console = Console;
    Client->Connection = Connection;
    Console->RefCount++;
    InsertTailList(&Console->Clients, &Client->Entry);
    return Client;
}

static VOID ConDrvDereferenceClient(IN OUT PCONDRV_CLIENT Client)
{
    PCONDRV_CONSOLE Console;

    if (--Client->RefCount)
	return;
    Console = Client->Console;
    RemoveEntryList(&Client->Entry);
    ExFreePoolWithTag(Client, CONDRV_TAG);
    ConDrvDereferenceConsole(Console);
}

static VOID ConDrvCancelFileWaits(IN PFILE_OBJECT FileObject)
{
    PCONDRV_FILE File = ConDrvFileFromObject(FileObject);
    PLIST_ENTRY Entry;

    if (!File || !File->Console)
	return;
    Entry = File->Console->ReadWaiters.Flink;
    while (Entry != &File->Console->ReadWaiters) {
	PLIST_ENTRY Next = Entry->Flink;
	PCONDRV_WAIT Wait = CONTAINING_RECORD(Entry, CONDRV_WAIT, Entry);

	if (Wait->FileObject == FileObject) {
	    RemoveEntryList(Entry);
	    Wait->Irp->IoStatus.Status = STATUS_CANCELLED;
	    Wait->Irp->IoStatus.Information = 0;
	    IoCompleteRequest(Wait->Irp, IO_NO_INCREMENT);
	    ExFreePoolWithTag(Wait, CONDRV_TAG);
	}
	Entry = Next;
    }
}

static NTSTATUS ConDrvGetProcessList(IN PCONDRV_CONSOLE Console, OUT PVOID Buffer,
				     IN ULONG Length, OUT PULONG_PTR Information)
{
    PULONG List = Buffer;
    PLIST_ENTRY Entry;
    ULONG Count = 0;

    *Information = 0;
    if (Length < sizeof(ULONG))
	return STATUS_INVALID_PARAMETER;
    for (Entry = Console->Clients.Flink; Entry != &Console->Clients; Entry = Entry->Flink)
	Count++;
    if (Count * sizeof(ULONG) > Length) {
	List[0] = Count;
	*Information = sizeof(ULONG);
	return STATUS_BUFFER_OVERFLOW;
    }
    Count = 0;
    for (Entry = Console->Clients.Flink; Entry != &Console->Clients;
	 Entry = Entry->Flink) {
	PCONDRV_CLIENT Client = CONTAINING_RECORD(Entry, CONDRV_CLIENT, Entry);
	List[Count++] = Client->Id;
    }
    *Information = Count * sizeof(ULONG);
    return STATUS_SUCCESS;
}

static NTSTATUS ConDrvConsoleIoctl(IN OUT PCONDRV_FILE File, IN OUT PIRP Irp,
				   IN PIO_STACK_LOCATION Stack)
{
    ULONG Code = Stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG InputLength = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG OutputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID Buffer = Irp->SystemBuffer;
    PCONDRV_SCREEN Screen;
    NTSTATUS Status;

    switch (Code) {
    case IOCTL_CONDRV_READ_INPUT:
    case IOCTL_CONDRV_READ_CONSOLE:
    case IOCTL_CONDRV_READ_CONSOLE_CONTROL:
    case IOCTL_CONDRV_READ_FILE:
	return ConDrvRead(File, Irp, Buffer, OutputLength);

    case IOCTL_CONDRV_WRITE_CONSOLE:
    case IOCTL_CONDRV_WRITE_FILE:
	Screen = File->Screen ? File->Screen :
				(File->Console ? File->Console->Active : NULL);
	Status = ConhostWriteText(Screen ? Screen->Id : 0, Buffer, InputLength);
	if (NT_SUCCESS(Status))
	    Irp->IoStatus.Information = InputLength;
	return Status;

    case IOCTL_CONDRV_FLUSH:
    case IOCTL_CONDRV_SETUP_INPUT:
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_GET_PROCESS_LIST:
	if (!File->Console)
	    return STATUS_INVALID_HANDLE;
	return ConDrvGetProcessList(File->Console, Buffer, OutputLength,
				    &Irp->IoStatus.Information);

    case IOCTL_CONDRV_ACTIVATE:
	if (File->Screen && File->Console) {
	    ConDrvSetActive(File->Console, File->Screen);
	    return STATUS_SUCCESS;
	}
	return STATUS_INVALID_HANDLE;

    case IOCTL_CONDRV_CTRL_EVENT:
	return STATUS_NOT_IMPLEMENTED;

    case IOCTL_CONDRV_SET_CTRL_ROUTINE:
	if (!File->Client || InputLength != sizeof(CONDRV_CTRL_ROUTINE))
	    return STATUS_INVALID_PARAMETER;
	File->Client->CtrlRoutine = ((PCONDRV_CTRL_ROUTINE)Buffer)->Routine;
	File->Client->GroupId = ((PCONDRV_CTRL_ROUTINE)Buffer)->GroupId;
	return STATUS_SUCCESS;

    default:
	return STATUS_INVALID_DEVICE_REQUEST;
    }
}

static NTAPI NTSTATUS ConDrvDispatchCreate(IN PDEVICE_OBJECT DeviceObject,
					   IN OUT PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT FileObject = Stack->FileObject;
    PUNICODE_STRING Name = &FileObject->FileName;
    PCONDRV_FILE Related = FileObject->RelatedFileObject ?
			       ConDrvFileFromObject(FileObject->RelatedFileObject) :
			       NULL;
    PCONDRV_FILE File;
    PCONDRV_CONSOLE Console = NULL;
    PCONDRV_CLIENT Client = NULL;
    PCONDRV_SCREEN Screen = NULL;
    NTSTATUS Status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(DeviceObject);

    File = ExAllocatePoolWithTag(NonPagedPool, sizeof(*File), CONDRV_TAG);
    if (!File)
	return ConDrvCompleteDispatch(Irp, STATUS_NO_MEMORY);
    RtlZeroMemory(File, sizeof(*File));
    File->FileObject = FileObject;

    if (Related && !Name->Length) {
	Status = STATUS_OBJECT_NAME_INVALID;
	goto out;
    }

    if (!Related) {
	if (ConDrvNameIs(Name, &ConDrvNameServer)) {
	    File->Type = ConDrvFileServer;
	} else if (ConDrvNameIs(Name, &ConDrvNameConnection)) {
	    Console = ConDrvGetDefaultConsole();
	    if (!Console) {
		Status = STATUS_NO_MEMORY;
		goto out;
	    }
	    Client = ConDrvCreateClient(Console, FileObject);
	    if (!Client) {
		Status = STATUS_NO_MEMORY;
		goto out;
	    }
	    File->Type = ConDrvFileConnection;
	    File->Client = Client;
	} else if (ConDrvNameIs(Name, &ConDrvNameInput) ||
		   ConDrvNameIs(Name, &ConDrvNameCurrentIn) ||
		   ConDrvNameIs(Name, &ConDrvNameConsole) ||
		   ConDrvNameIs(Name, &ConDrvNameRoot) || !Name->Length) {
	    Console = ConDrvGetDefaultConsole();
	    if (!Console) {
		Status = STATUS_NO_MEMORY;
		goto out;
	    }
	    Client = ConDrvCreateClient(Console, NULL);
	    if (!Client) {
		Status = STATUS_NO_MEMORY;
		goto out;
	    }
	    Console->RefCount++;
	    File->Type = ConDrvNameIs(Name, &ConDrvNameInput) ? ConDrvFileInput :
								ConDrvFileConsole;
	    File->Console = Console;
	    File->Client = Client;
	} else if (ConDrvNameIs(Name, &ConDrvNameOutput) ||
		   ConDrvNameIs(Name, &ConDrvNameCurrentOut) ||
		   ConDrvNameIs(Name, &ConDrvNameScreenBuffer)) {
	    Console = ConDrvGetDefaultConsole();
	    if (!Console) {
		Status = STATUS_NO_MEMORY;
		goto out;
	    }
	    Client = ConDrvCreateClient(Console, NULL);
	    if (!Client) {
		Status = STATUS_NO_MEMORY;
		goto out;
	    }
	    File->Client = Client;
	    Screen = ConDrvCreateScreen(Console);
	    if (!Screen) {
		Status = STATUS_NO_MEMORY;
		goto out;
	    }
	    File->Type = ConDrvNameIs(Name, &ConDrvNameOutput) ? ConDrvFileOutput :
								 ConDrvFileScreen;
	    File->Screen = Screen;
	    if (ConDrvNameIs(Name, &ConDrvNameCurrentOut) ||
		ConDrvNameIs(Name, &ConDrvNameScreenBuffer))
		ConDrvSetActive(Console, Screen);
	} else {
	    Status = STATUS_OBJECT_NAME_NOT_FOUND;
	}
	goto out;
    }

    if (Related->Type == ConDrvFileServer && ConDrvNameIs(Name, &ConDrvNameReference)) {
	Console = ConDrvCreateConsole();
	if (!Console) {
	    Status = STATUS_NO_MEMORY;
	    goto out;
	}
	Related->Console = Console;
	File->Type = ConDrvFileConsole;
	Console->RefCount++;
	File->Console = Console;
    } else if (Related->Type == ConDrvFileConsole &&
	       ConDrvNameIs(Name, &ConDrvNameConnection)) {
	Client = ConDrvCreateClient(Related->Console, FileObject);
	if (!Client) {
	    Status = STATUS_NO_MEMORY;
	    goto out;
	}
	File->Type = ConDrvFileConnection;
	File->Client = Client;
    } else if (Related->Type == ConDrvFileConnection &&
	       ConDrvNameIs(Name, &ConDrvNameReference)) {
	if (!Related->Client) {
	    Status = STATUS_INVALID_HANDLE;
	    goto out;
	}
	File->Client = Related->Client;
	File->Client->RefCount++;
	File->Console = Related->Client->Console;
	File->Console->RefCount++;
	File->Type = ConDrvFileConsole;
    } else if (Related->Type == ConDrvFileConsole &&
	       ConDrvNameIs(Name, &ConDrvNameReference)) {
	File->Console = Related->Console;
	File->Console->RefCount++;
	File->Type = ConDrvFileConsole;
    } else {
	Status = STATUS_OBJECT_NAME_NOT_FOUND;
    }

out:
    if (!NT_SUCCESS(Status)) {
	if (File->Client)
	    ConDrvDereferenceClient(File->Client);
	if (File->Console)
	    ConDrvDereferenceConsole(File->Console);
	if (File->Screen)
	    ConDrvDereferenceScreen(File->Screen);
	ExFreePoolWithTag(File, CONDRV_TAG);
	return ConDrvCompleteDispatch(Irp, Status);
    }

    FileObject->FsContext = File;
    Irp->IoStatus.Information = FILE_OPENED;
    return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);
}

static NTAPI NTSTATUS ConDrvDispatchCleanup(IN PDEVICE_OBJECT DeviceObject,
					    IN OUT PIRP Irp)
{
    PFILE_OBJECT FileObject = IoGetCurrentIrpStackLocation(Irp)->FileObject;

    UNREFERENCED_PARAMETER(DeviceObject);

    ConDrvCancelFileWaits(FileObject);
    return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);
}

static NTAPI NTSTATUS ConDrvDispatchClose(IN PDEVICE_OBJECT DeviceObject, IN OUT PIRP Irp)
{
    PFILE_OBJECT FileObject = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    PCONDRV_FILE File = ConDrvFileFromObject(FileObject);

    UNREFERENCED_PARAMETER(DeviceObject);

    if (!File)
	return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);
    ConDrvCancelFileWaits(FileObject);
    if (File->Console)
	ConDrvDereferenceConsole(File->Console);
    if (File->Screen)
	ConDrvDereferenceScreen(File->Screen);
    if (File->Client)
	ConDrvDereferenceClient(File->Client);
    FileObject->FsContext = NULL;
    ExFreePoolWithTag(File, CONDRV_TAG);
    return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);
}

static NTAPI NTSTATUS ConDrvDispatchRead(IN PDEVICE_OBJECT DeviceObject, IN OUT PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PCONDRV_FILE File = ConDrvFileFromObject(Stack->FileObject);
    NTSTATUS Status;

    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    if (!File || (File->Type != ConDrvFileConsole && File->Type != ConDrvFileInput))
	return ConDrvCompleteDispatch(Irp, STATUS_OBJECT_TYPE_MISMATCH);
    Status = ConDrvRead(File, Irp, Irp->SystemBuffer, Stack->Parameters.Read.Length);
    return ConDrvCompleteDispatch(Irp, Status);
}

static NTAPI NTSTATUS ConDrvDispatchWrite(IN PDEVICE_OBJECT DeviceObject, IN OUT PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PCONDRV_FILE File = ConDrvFileFromObject(Stack->FileObject);
    PCONDRV_SCREEN Screen;
    ULONG Length = Stack->Parameters.Write.Length;
    NTSTATUS Status;

    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    if (!File || (File->Type != ConDrvFileScreen && File->Type != ConDrvFileOutput))
	return ConDrvCompleteDispatch(Irp, STATUS_OBJECT_TYPE_MISMATCH);
    Screen = File->Screen ? File->Screen : (File->Console ? File->Console->Active : NULL);
    if (!Screen)
	return ConDrvCompleteDispatch(Irp, STATUS_INVALID_HANDLE);
    Status = ConhostWriteText(Screen->Id, Irp->SystemBuffer, Length);
    if (NT_SUCCESS(Status))
	Irp->IoStatus.Information = Length;
    return ConDrvCompleteDispatch(Irp, Status);
}

static NTAPI NTSTATUS ConDrvDispatchDeviceControl(IN PDEVICE_OBJECT DeviceObject,
						  IN OUT PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PCONDRV_FILE File = ConDrvFileFromObject(Stack->FileObject);
    NTSTATUS Status;

    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    if (!File)
	return ConDrvCompleteDispatch(Irp, STATUS_INVALID_HANDLE);
    if (File->Type == ConDrvFileServer)
	return ConDrvCompleteDispatch(Irp, STATUS_INVALID_DEVICE_REQUEST);
    if (File->Type == ConDrvFileConnection) {
	if (Stack->Parameters.DeviceIoControl.IoControlCode ==
	    IOCTL_CONDRV_SET_CTRL_ROUTINE) {
	    PCONDRV_CTRL_ROUTINE Ctrl = Irp->SystemBuffer;

	    if (Stack->Parameters.DeviceIoControl.InputBufferLength != sizeof(*Ctrl))
		Status = STATUS_INVALID_PARAMETER;
	    else {
		File->Client->CtrlRoutine = Ctrl->Routine;
		File->Client->GroupId = Ctrl->GroupId;
		Status = STATUS_SUCCESS;
	    }
	} else {
	    Status = STATUS_NOT_SUPPORTED;
	}
	return ConDrvCompleteDispatch(Irp, Status);
    }
    Status = ConDrvConsoleIoctl(File, Irp, Stack);
    return ConDrvCompleteDispatch(Irp, Status);
}

static NTAPI NTSTATUS ConDrvDispatchFlush(IN PDEVICE_OBJECT DeviceObject, IN OUT PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);
}

static NTAPI NTSTATUS ConDrvDispatchQueryVolume(IN PDEVICE_OBJECT DeviceObject,
						IN OUT PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PFILE_FS_DEVICE_INFORMATION Info = Irp->SystemBuffer;

    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    if (Stack->Parameters.QueryVolume.FsInformationClass != FileFsDeviceInformation)
	return ConDrvCompleteDispatch(Irp, STATUS_NOT_IMPLEMENTED);
    if (Stack->Parameters.QueryVolume.Length < sizeof(*Info))
	return ConDrvCompleteDispatch(Irp, STATUS_BUFFER_TOO_SMALL);
    Info->DeviceType = FILE_DEVICE_CONSOLE;
    Info->Characteristics = FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL;
    Irp->IoStatus.Information = sizeof(*Info);
    return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);
}

static NTAPI NTSTATUS ConDrvDispatchInvalid(IN PDEVICE_OBJECT DeviceObject,
					    IN OUT PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    return ConDrvCompleteDispatch(Irp, STATUS_INVALID_DEVICE_REQUEST);
}

static VOID ConDrvCreateLink(IN PCWSTR Link, IN PCWSTR Target)
{
    UNICODE_STRING LinkName, TargetName;

    RtlInitUnicodeString(&LinkName, Link);
    RtlInitUnicodeString(&TargetName, Target);
    IoCreateSymbolicLink(&LinkName, &TargetName);
}

static NTAPI VOID ConDrvInputWorkItem(IN PDEVICE_OBJECT DeviceObject,
				      IN OPTIONAL PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    ConhostInputLoop();
}

NTAPI NTSTATUS DriverEntry(IN PDRIVER_OBJECT DriverObject,
			   IN PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING DeviceName = RTL_CONSTANT_STRING(L"\\Device\\ConDrv");
    PDEVICE_OBJECT DeviceObject;
    NTSTATUS Status;
    ULONG Index;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&ConDrvHost, sizeof(ConDrvHost));
    for (Index = 0; Index <= IRP_MJ_MAXIMUM_FUNCTION; Index++)
	DriverObject->MajorFunction[Index] = ConDrvDispatchInvalid;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = ConDrvDispatchCreate;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = ConDrvDispatchCleanup;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = ConDrvDispatchClose;
    DriverObject->MajorFunction[IRP_MJ_READ] = ConDrvDispatchRead;
    DriverObject->MajorFunction[IRP_MJ_WRITE] = ConDrvDispatchWrite;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ConDrvDispatchDeviceControl;
    DriverObject->MajorFunction[IRP_MJ_FLUSH_BUFFERS] = ConDrvDispatchFlush;
    DriverObject->MajorFunction[IRP_MJ_QUERY_VOLUME_INFORMATION] =
	ConDrvDispatchQueryVolume;

    Status = IoCreateDevice(DriverObject, 0, &DeviceName, FILE_DEVICE_CONSOLE,
			    FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL, FALSE,
			    &DeviceObject);
    if (!NT_SUCCESS(Status))
	return Status;
    DeviceObject->Flags |= DO_BUFFERED_IO;
    DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
    ConDrvHost.DeviceObject = DeviceObject;
    ConDrvHost.DefaultConsole = ConDrvCreateConsole();
    if (!ConDrvHost.DefaultConsole)
	return STATUS_NO_MEMORY;

    ConhostOperations.InjectInput = ConDrvInjectInput;
    Status = ConhostInitialize(&ConhostOperations, &ConDrvHost);
    if (!NT_SUCCESS(Status))
	return Status;
    ConDrvHost.InputWorkItem = IoAllocateWorkItem(DeviceObject);
    if (!ConDrvHost.InputWorkItem)
	return STATUS_NO_MEMORY;
    IoQueueWorkItem(ConDrvHost.InputWorkItem, ConDrvInputWorkItem, DelayedWorkQueue,
		    NULL);

    ConDrvCreateLink(L"\\DosDevices\\CON", L"\\Device\\ConDrv\\Console");
    ConDrvCreateLink(L"\\DosDevices\\CONIN$", L"\\Device\\ConDrv\\CurrentIn");
    ConDrvCreateLink(L"\\DosDevices\\CONOUT$", L"\\Device\\ConDrv\\CurrentOut");
    return STATUS_SUCCESS;
}
