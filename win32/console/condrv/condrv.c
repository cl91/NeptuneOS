/*
 * PROJECT:     LiberNT Console Driver
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Console device objects, process attachment and console host queue
 * COPYRIGHT:   Copyright 2026 Ahmed ARIF <arif.ing@outlook.com>
 */

#include <ntddk.h>
#include <condrvhost.h>

#define CONDRV_TAG 'vDdC'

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
#define IOCTL_CONDRV_GET_PROCESS_LIST \
    CTL_CODE(FILE_DEVICE_CONSOLE, 23, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CONDRV_READ_CONSOLE_CONTROL \
    CTL_CODE(FILE_DEVICE_CONSOLE, 24, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_CONDRV_WRITE_CONSOLE \
    CTL_CODE(FILE_DEVICE_CONSOLE, 30, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_CONDRV_WRITE_FILE \
    CTL_CODE(FILE_DEVICE_CONSOLE, 31, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_CONDRV_ACTIVATE \
    CTL_CODE(FILE_DEVICE_CONSOLE, 36, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_CONDRV_BIND_PID \
    CTL_CODE(FILE_DEVICE_CONSOLE, 51, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CONDRV_SETUP_INPUT \
    CTL_CODE(FILE_DEVICE_CONSOLE, 60, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CONDRV_INIT_OUTPUT \
    CTL_CODE(FILE_DEVICE_CONSOLE, 90, METHOD_BUFFERED, 0)
#define IOCTL_CONDRV_CLOSE_OUTPUT \
    CTL_CODE(FILE_DEVICE_CONSOLE, 91, METHOD_BUFFERED, 0)

#define CONDRV_ATTACH_PARENT_PROCESS	((ULONG) - 1)
#define CONDRV_WRITE_BEHIND_LIMIT	(1024 * 1024)
#define CONDRV_CTRL_C_EVENT		0
#define CONDRV_CTRL_BREAK_EVENT	1
#define CONDRV_CTRL_SHUTDOWN_EVENT	6

typedef enum _CONDRV_FILE_TYPE {
    ConDrvFileServer = 1,
    ConDrvFileConsole,
    ConDrvFileScreen,
    ConDrvFileInput,
    ConDrvFileOutput,
    ConDrvFileConnection
} CONDRV_FILE_TYPE;

typedef struct _CONDRV_CONSOLE CONDRV_CONSOLE, *PCONDRV_CONSOLE;
typedef struct _CONDRV_SERVER CONDRV_SERVER, *PCONDRV_SERVER;
typedef struct _CONDRV_SCREEN CONDRV_SCREEN, *PCONDRV_SCREEN;

struct _CONDRV_CONSOLE {
    KSPIN_LOCK Lock;
    LONG RefCount;
    PCONDRV_SERVER Server;
    PCONDRV_SCREEN Active;
    ULONG LastId;
    BOOLEAN Signaled;
    LIST_ENTRY Screens;
    LIST_ENTRY Files;
};

struct _CONDRV_SCREEN {
    LONG RefCount;
    ULONG Id;
    PCONDRV_CONSOLE Console;
    LIST_ENTRY Entry;
};

struct _CONDRV_SERVER {
    PCONDRV_CONSOLE Console;
    PFILE_OBJECT FileObject;
    PEPROCESS Process;
    LIST_ENTRY Queue;
    LIST_ENTRY ReadQueue;
    BOOLEAN Busy;
    ULONG PendingBytes;
    LONG ScratchBusy;
    ULONG ScratchSize;
    PUCHAR Scratch;
    HANDLE DeliveredProcessId;
};

typedef struct _CONDRV_FILE {
    CONDRV_FILE_TYPE Type;
    PFILE_OBJECT FileObject;
    PCONDRV_SERVER Server;
    PCONDRV_CONSOLE Console;
    PCONDRV_SCREEN Screen;
    PCONDRV_CONSOLE Mirror;
    LIST_ENTRY MirrorEntry;
    LONG NoEventIrps;
    BOOLEAN Opening;
    KEVENT WaitEvent;
} CONDRV_FILE, *PCONDRV_FILE;

typedef struct _CONDRV_REQUEST {
    LIST_ENTRY Entry;
    ULONG Code;
    ULONG Output;
    PIRP Irp;
    PVOID InData;
    ULONG InSize;
    ULONG OutSize;
    BOOLEAN Delivered;
    BOOLEAN Fast;
    BOOLEAN Abandoned;
    BOOLEAN Async;
    NTSTATUS Status;
    ULONG_PTR Information;
    PVOID OutBuffer;
    HANDLE ProcessId;
    KEVENT Done;
} CONDRV_REQUEST, *PCONDRV_REQUEST;

typedef struct _CONDRV_PROCESS {
    LIST_ENTRY Entry;
    LIST_ENTRY HashEntry;
    PEPROCESS Process;
    PCONDRV_CONSOLE Console;
    PFILE_OBJECT Connection;
    ULONGLONG CtrlRoutine;
    ULONG GroupId;
} CONDRV_PROCESS, *PCONDRV_PROCESS;

typedef struct _CONDRV_PROCESS_REF {
    PEPROCESS Process;
    ULONGLONG Routine;
} CONDRV_PROCESS_REF, *PCONDRV_PROCESS_REF;

typedef struct _CONDRV_CTRL_EVENT {
    LONG Event;
    ULONG GroupId;
} CONDRV_CTRL_EVENT, *PCONDRV_CTRL_EVENT;

typedef struct _CONDRV_DEFERRED {
    LIST_ENTRY Irps;
    LIST_ENTRY Processes;
} CONDRV_DEFERRED, *PCONDRV_DEFERRED;

typedef struct _CONDRV_DEFERRED_PROCESS {
    LIST_ENTRY Entry;
    PEPROCESS Process;
    BOOLEAN Terminate;
} CONDRV_DEFERRED_PROCESS, *PCONDRV_DEFERRED_PROCESS;

#define CONDRV_PROCESS_BUCKETS 64

static EX_SPIN_LOCK ConDrvLock;
static LIST_ENTRY ConDrvProcessList;
static LIST_ENTRY ConDrvProcessHash[CONDRV_PROCESS_BUCKETS];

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
static const UNICODE_STRING ConDrvNameRelReference = RTL_CONSTANT_STRING(L"Reference");
static const UNICODE_STRING ConDrvNameRelConnection = RTL_CONSTANT_STRING(L"Connection");

static VOID ConDrvInitDeferred(_Out_ PCONDRV_DEFERRED Deferred)
{
    InitializeListHead(&Deferred->Irps);
    InitializeListHead(&Deferred->Processes);
}

static PLIST_ENTRY ConDrvProcessBucket(_In_ PEPROCESS Process)
{
    ULONG_PTR Key = (ULONG_PTR)Process >> 6;

    return &ConDrvProcessHash[(Key ^ (Key >> 6) ^ (Key >> 12)) & (CONDRV_PROCESS_BUCKETS-1)];
}

static PCONDRV_PROCESS ConDrvFindProcess(_In_ PEPROCESS Process)
{
    PLIST_ENTRY Bucket = ConDrvProcessBucket(Process);
    PLIST_ENTRY Entry;

    for (Entry = Bucket->Flink; Entry != Bucket; Entry = Entry->Flink) {
	PCONDRV_PROCESS Attached = CONTAINING_RECORD(Entry, CONDRV_PROCESS, HashEntry);
	if (Attached->Process == Process)
	    return Attached;
    }
    return NULL;
}

static PCONDRV_CONSOLE ConDrvCurrentConsole(VOID)
{
    PCONDRV_PROCESS Attached = ConDrvFindProcess(PsGetCurrentProcess());
    return Attached ? Attached->Console : NULL;
}

static VOID ConDrvSyncFileEvent(_In_ PCONDRV_FILE File)
{
    if (File->FileObject->Flags & FO_INDIRECT_WAIT_OBJECT) {
	if (File->Mirror && File->Mirror->Signaled)
	    KeSetEvent(&File->WaitEvent, IO_NO_INCREMENT, FALSE);
	else
	    KeClearEvent(&File->WaitEvent);
	return;
    }
    if (File->NoEventIrps)
	return;
    if (File->Opening) {
	if (!(File->FileObject->Flags & FO_HANDLE_CREATED)) {
	    if (File->Mirror && File->Mirror->Signaled) {
		File->FileObject->Event.Header.Type = NotificationEvent;
		KeSetEvent(&File->FileObject->Event, IO_NO_INCREMENT, FALSE);
	    } else {
		File->FileObject->Event.Header.Type = SynchronizationEvent;
	    }
	    return;
	}
	File->Opening = FALSE;
    }
    if (File->FileObject->Event.Header.Type == SynchronizationEvent &&
	File->FileObject->Event.Header.SignalState) {
	/* A synchronous caller has not consumed its completion yet: leave it signaled
	 * while input remains. */
	if (File->Mirror && File->Mirror->Signaled)
	    File->FileObject->Event.Header.Type = NotificationEvent;
	return;
    }
    File->FileObject->Event.Header.Type = NotificationEvent;
    if (File->Mirror && File->Mirror->Signaled)
	KeSetEvent(&File->FileObject->Event, IO_NO_INCREMENT, FALSE);
    else
	KeClearEvent(&File->FileObject->Event);
}

static VOID ConDrvUpdateFileEvent(_In_ PCONDRV_FILE File)
{
    if (File->FileObject->Busy && !(File->FileObject->Flags & FO_INDIRECT_WAIT_OBJECT))
	return;
    ConDrvSyncFileEvent(File);
}

static VOID ConDrvDereferenceScreen(_In_ PCONDRV_SCREEN Screen);

static VOID ConDrvUpdateFileEventShared(_In_ PCONDRV_FILE File, _In_ BOOLEAN Sync);

static VOID ConDrvSetMirror(_In_ PCONDRV_FILE File, _In_opt_ PCONDRV_CONSOLE Console)
{
    if (File->Mirror == Console)
	return;
    if (File->Mirror)
	RemoveEntryList(&File->MirrorEntry);
    File->Mirror = Console;
    if (Console)
	InsertTailList(&Console->Files, &File->MirrorEntry);
    else
	InitializeListHead(&File->MirrorEntry);
    if (File->Type == ConDrvFileOutput) {
	PCONDRV_SCREEN Old = File->Screen;

	File->Screen = Console ? Console->Active : NULL;
	if (File->Screen)
	    File->Screen->RefCount++;
	if (Old)
	    ConDrvDereferenceScreen(Old);
    }
}

static VOID ConDrvSignalConsole(_In_ PCONDRV_CONSOLE Console, _In_ BOOLEAN Signaled)
{
    PLIST_ENTRY Entry;

    Console->Signaled = Signaled;
    for (Entry = Console->Files.Flink; Entry != &Console->Files; Entry = Entry->Flink)
	ConDrvUpdateFileEvent(CONTAINING_RECORD(Entry, CONDRV_FILE, MirrorEntry));
}

static VOID ConDrvUpdateServerEvent(_In_ PCONDRV_SERVER Server)
{
    if (!Server->FileObject)
	return;
    if (!Server->Console || !IsListEmpty(&Server->Queue))
	KeSetEvent(&Server->FileObject->Event, IO_NO_INCREMENT, FALSE);
    else
	KeClearEvent(&Server->FileObject->Event);
}

static BOOLEAN ConDrvIsBlockingRead(_In_ ULONG Code)
{
    switch (Code) {
    case IOCTL_CONDRV_READ_INPUT:
    case IOCTL_CONDRV_READ_CONSOLE:
    case IOCTL_CONDRV_READ_CONSOLE_CONTROL:
    case IOCTL_CONDRV_READ_FILE:
	return TRUE;
    default:
	return FALSE;
    }
}

static VOID ConDrvQueueNotify(_In_ PCONDRV_SERVER Server, _In_ ULONG Code,
			      _In_ ULONG Output)
{
    PCONDRV_REQUEST Request;

    Request = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Request), CONDRV_TAG);
    if (!Request)
	return;
    RtlZeroMemory(Request, sizeof(*Request));
    Request->Code = Code;
    Request->Output = Output;
    InsertTailList(&Server->Queue, &Request->Entry);
    ConDrvUpdateServerEvent(Server);
}

static VOID ConDrvDetachIrp(_In_ PCONDRV_REQUEST Request, _In_ NTSTATUS Status,
			    _In_ ULONG_PTR Information,
			    _Inout_ PCONDRV_DEFERRED Deferred)
{
    PIRP Irp = Request->Irp;

    if (!Irp)
	return;
    Request->Irp = NULL;
    Irp->Tail.Overlay.DriverContext[0] = NULL;
    if (!IoSetCancelRoutine(Irp, NULL))
	return;
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    InsertTailList(&Deferred->Irps, &Irp->Tail.Overlay.ListEntry);
}

static VOID ConDrvFreeRequest(_In_ PCONDRV_REQUEST Request)
{
    ExFreePoolWithTag(Request, CONDRV_TAG);
}

static VOID ConDrvFinishFastRequest(_In_ PCONDRV_REQUEST Request, _In_ NTSTATUS Status,
				    _In_ ULONG_PTR Information)
{
    if (Request->Abandoned) {
	ConDrvFreeRequest(Request);
	return;
    }
    Request->Status = Status;
    Request->Information = Information;
    KeSetEvent(&Request->Done, IO_NO_INCREMENT, FALSE);
}

static VOID ConDrvAbortRequest(_In_ PCONDRV_REQUEST Request,
			       _Inout_ PCONDRV_DEFERRED Deferred)
{
    if (Request->Fast) {
	ConDrvFinishFastRequest(Request, STATUS_CANCELLED, 0);
	return;
    }
    ConDrvDetachIrp(Request, STATUS_CANCELLED, 0, Deferred);
    ConDrvFreeRequest(Request);
}

static VOID ConDrvDeferProcess(_In_ PEPROCESS Process, _In_ BOOLEAN Terminate,
			       _Inout_ PCONDRV_DEFERRED Deferred)
{
    PCONDRV_DEFERRED_PROCESS Item;

    Item = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Item), CONDRV_TAG);
    if (!Item) {
	if (!Terminate)
	    ObDereferenceObject(Process);
	return;
    }
    Item->Process = Process;
    Item->Terminate = Terminate;
    if (Terminate)
	ObReferenceObject(Process);
    InsertTailList(&Deferred->Processes, &Item->Entry);
}

static VOID ConDrvDereferenceConsole(_In_ PCONDRV_CONSOLE Console,
				     _Inout_ PCONDRV_DEFERRED Deferred);

static VOID ConDrvDisconnectServer(_In_ PCONDRV_SERVER Server,
				   _Inout_ PCONDRV_DEFERRED Deferred)
{
    PCONDRV_CONSOLE Console = Server->Console;
    ULONG Pending = 0;

    while (!IsListEmpty(&Server->Queue)) {
	PCONDRV_REQUEST Request = CONTAINING_RECORD(RemoveHeadList(&Server->Queue),
						     CONDRV_REQUEST, Entry);

	if (Request->Async && !Request->Delivered)
	    Pending++;
	ConDrvAbortRequest(Request, Deferred);
    }
    while (!IsListEmpty(&Server->ReadQueue))
	ConDrvAbortRequest(CONTAINING_RECORD(RemoveHeadList(&Server->ReadQueue),
					     CONDRV_REQUEST, Entry),
			   Deferred);
    Server->Busy = FALSE;
    Server->PendingBytes = 0;
    if (Console) {
	Console->Server = NULL;
	Server->Console = NULL;
    }
    ConDrvUpdateServerEvent(Server);
    while (Console && Pending--)
	ConDrvDereferenceConsole(Console, Deferred);
}

static VOID ConDrvDereferenceScreen(_In_ PCONDRV_SCREEN Screen)
{
    if (--Screen->RefCount)
	return;
    if (Screen->Console) {
	RemoveEntryList(&Screen->Entry);
	if (Screen->Console->Server)
	    ConDrvQueueNotify(Screen->Console->Server, IOCTL_CONDRV_CLOSE_OUTPUT,
			      Screen->Id);
    }
    ExFreePoolWithTag(Screen, CONDRV_TAG);
}

static VOID ConDrvDestroyConsole(_In_ PCONDRV_CONSOLE Console,
				 _Inout_ PCONDRV_DEFERRED Deferred)
{
    PCONDRV_SCREEN Active;

    if (Console->Server)
	ConDrvDisconnectServer(Console->Server, Deferred);

    while (!IsListEmpty(&Console->Files)) {
	PCONDRV_FILE File = CONTAINING_RECORD(Console->Files.Flink, CONDRV_FILE,
					       MirrorEntry);
	ConDrvSetMirror(File, NULL);
	ConDrvUpdateFileEvent(File);
    }

    while (!IsListEmpty(&Console->Screens)) {
	PCONDRV_SCREEN Screen = CONTAINING_RECORD(RemoveHeadList(&Console->Screens),
						   CONDRV_SCREEN, Entry);
	Screen->Console = NULL;
    }

    Active = Console->Active;
    Console->Active = NULL;
    if (Active)
	ConDrvDereferenceScreen(Active);

    ExFreePoolWithTag(Console, CONDRV_TAG);
}

static VOID ConDrvDereferenceConsole(_In_ PCONDRV_CONSOLE Console,
				     _Inout_ PCONDRV_DEFERRED Deferred)
{
    if (--Console->RefCount == 0)
	ConDrvDestroyConsole(Console, Deferred);
}

static VOID ConDrvSetActive(_In_ PCONDRV_CONSOLE Console, _In_ PCONDRV_SCREEN Screen)
{
    PCONDRV_SCREEN Old = Console->Active;

    if (Old == Screen)
	return;
    Screen->RefCount++;
    Console->Active = Screen;
    if (Old)
	ConDrvDereferenceScreen(Old);
    if (Console->Server)
	ConDrvQueueNotify(Console->Server, IOCTL_CONDRV_ACTIVATE, Screen->Id);
}

static VOID ConDrvCloseScreen(_In_ PCONDRV_SCREEN Screen)
{
    PCONDRV_CONSOLE Console = Screen->Console;
    PLIST_ENTRY Entry;

    if (Console && Console->Active == Screen && Screen->RefCount == 2) {
	for (Entry = Console->Screens.Flink; Entry != &Console->Screens;
	     Entry = Entry->Flink) {
	    PCONDRV_SCREEN Other = CONTAINING_RECORD(Entry, CONDRV_SCREEN, Entry);

	    if (Other != Screen) {
		ConDrvSetActive(Console, Other);
		break;
	    }
	}
    }
    ConDrvDereferenceScreen(Screen);
}

static PCONDRV_SCREEN ConDrvCreateScreen(_In_ PCONDRV_CONSOLE Console)
{
    PCONDRV_SCREEN Screen;

    if (Console->LastId == MAXULONG)
	return NULL;
    Screen = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Screen), CONDRV_TAG);
    if (!Screen)
	return NULL;
    RtlZeroMemory(Screen, sizeof(*Screen));
    Screen->RefCount = 1;
    Screen->Id = ++Console->LastId;
    Screen->Console = Console;
    InsertHeadList(&Console->Screens, &Screen->Entry);
    if (Console->Server)
	ConDrvQueueNotify(Console->Server, IOCTL_CONDRV_INIT_OUTPUT, Screen->Id);
    if (!Console->Active)
	ConDrvSetActive(Console, Screen);
    return Screen;
}

static PCONDRV_CONSOLE ConDrvCreateConsole(_In_ PCONDRV_SERVER Server)
{
    PCONDRV_CONSOLE Console;
    PCONDRV_SCREEN Screen;

    Console = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Console), CONDRV_TAG);
    if (!Console)
	return NULL;
    RtlZeroMemory(Console, sizeof(*Console));
    KeInitializeSpinLock(&Console->Lock);
    Console->RefCount = 1;
    InitializeListHead(&Console->Screens);
    InitializeListHead(&Console->Files);

    Screen = ConDrvCreateScreen(Console);
    if (!Screen) {
	ExFreePoolWithTag(Console, CONDRV_TAG);
	return NULL;
    }
    ConDrvDereferenceScreen(Screen);

    Console->Server = Server;
    Server->Console = Console;
    ConDrvUpdateServerEvent(Server);
    return Console;
}

static NTSTATUS ConDrvAttachProcess(_In_ PEPROCESS Process, _In_ PCONDRV_CONSOLE Console,
				    _In_ PFILE_OBJECT Connection)
{
    PCONDRV_PROCESS Attached;

    if (ConDrvFindProcess(Process))
	return STATUS_ACCESS_DENIED;
    Attached = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Attached), CONDRV_TAG);
    if (!Attached)
	return STATUS_NO_MEMORY;
    RtlZeroMemory(Attached, sizeof(*Attached));
    ObReferenceObject(Process);
    Attached->Process = Process;
    Attached->Console = Console;
    Attached->Connection = Connection;
    Console->RefCount++;
    InsertHeadList(&ConDrvProcessList, &Attached->Entry);
    InsertHeadList(ConDrvProcessBucket(Process), &Attached->HashEntry);
    return STATUS_SUCCESS;
}

static VOID ConDrvDetachConnection(_In_ PFILE_OBJECT Connection,
				   _Inout_ PCONDRV_DEFERRED Deferred)
{
    PLIST_ENTRY Entry;

    for (Entry = ConDrvProcessList.Flink; Entry != &ConDrvProcessList;
	 Entry = Entry->Flink) {
	PCONDRV_PROCESS Attached = CONTAINING_RECORD(Entry, CONDRV_PROCESS, Entry);
	if (Attached->Connection != Connection)
	    continue;
	RemoveEntryList(&Attached->Entry);
	RemoveEntryList(&Attached->HashEntry);
	ConDrvDereferenceConsole(Attached->Console, Deferred);
	ConDrvDeferProcess(Attached->Process, FALSE, Deferred);
	ExFreePoolWithTag(Attached, CONDRV_TAG);
	return;
    }
}

static VOID ConDrvFinishIrp(_In_ PIRP Irp)
{
    PFILE_OBJECT FileObject = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    BOOLEAN NoEvent = Irp->Tail.Overlay.DriverContext[1] != NULL;

    if (NoEvent)
	ObReferenceObject(FileObject);
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    if (NoEvent) {
	PCONDRV_FILE File = FileObject->FsContext;
	KIRQL OldIrql;

	OldIrql = ExAcquireSpinLockExclusive(&ConDrvLock);
	/* A request queued on the file after this one owns the event: signalling it would
	 * end that wait early */
	if (File->NoEventIrps == 1)
	    KeSetEvent(&FileObject->Event, IO_NO_INCREMENT, FALSE);
	if (InterlockedDecrement(&File->NoEventIrps) == 0 &&
	    (FileObject->Flags & FO_SYNCHRONOUS_IO))
	    ConDrvUpdateFileEventShared(File, TRUE);
	ExReleaseSpinLockExclusive(&ConDrvLock, OldIrql);
	ObDereferenceObject(FileObject);
    }
}

static VOID ConDrvRunDeferred(_Inout_ PCONDRV_DEFERRED Deferred)
{
    while (!IsListEmpty(&Deferred->Irps)) {
	PIRP Irp = CONTAINING_RECORD(RemoveHeadList(&Deferred->Irps), IRP,
				     Tail.Overlay.ListEntry);
	ConDrvFinishIrp(Irp);
    }

    while (!IsListEmpty(&Deferred->Processes)) {
	PCONDRV_DEFERRED_PROCESS Item = CONTAINING_RECORD(
	    RemoveHeadList(&Deferred->Processes), CONDRV_DEFERRED_PROCESS, Entry);

	if (Item->Terminate) {
	    HANDLE ProcessHandle;

	    if (NT_SUCCESS(ObOpenObjectByPointer(Item->Process, OBJ_KERNEL_HANDLE, NULL,
						 PROCESS_ALL_ACCESS, *PsProcessType,
						 KernelMode, &ProcessHandle))) {
		ZwTerminateProcess(ProcessHandle, STATUS_SUCCESS);
		ZwClose(ProcessHandle);
	    }
	}
	ObDereferenceObject(Item->Process);
	ExFreePoolWithTag(Item, CONDRV_TAG);
    }
}

static NTAPI VOID ConDrvCancelIrp(_Inout_ PDEVICE_OBJECT DeviceObject,
				  _Inout_ _IRQL_uses_cancel_ PIRP Irp)
{
    PCONDRV_CONSOLE Console;
    PCONDRV_REQUEST Request;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    IoReleaseCancelSpinLock(Irp->CancelIrql);

    OldIrql = ExAcquireSpinLockShared(&ConDrvLock);
    if (ReadPointerAcquire(&Irp->Tail.Overlay.DriverContext[0])) {
	Console = Irp->Tail.Overlay.DriverContext[2];
	KeAcquireSpinLockAtDpcLevel(&Console->Lock);
	Request = Irp->Tail.Overlay.DriverContext[0];
	if (Request) {
	    Irp->Tail.Overlay.DriverContext[0] = NULL;
	    Request->Irp = NULL;
	    if (!Request->Delivered) {
		RemoveEntryList(&Request->Entry);
		ConDrvFreeRequest(Request);
	    }
	}
	KeReleaseSpinLockFromDpcLevel(&Console->Lock);
    }
    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);

    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    ConDrvFinishIrp(Irp);
}

static BOOLEAN ConDrvQueueWriteBehind(_In_ PCONDRV_SERVER Server,
				      _In_ PCONDRV_REQUEST Request)
{
    ULONG Cost = sizeof(*Request) + Request->InSize;

    if (!Server->Console || Request->InSize > CONDRV_WRITE_BEHIND_LIMIT ||
	Cost > CONDRV_WRITE_BEHIND_LIMIT - Server->PendingBytes)
	return FALSE;
    Request->Async = TRUE;
    Server->PendingBytes += Cost;
    Server->Console->RefCount++;
    InsertTailList(&Server->Queue, &Request->Entry);
    ConDrvUpdateServerEvent(Server);
    return TRUE;
}

static NTSTATUS ConDrvQueueIrp(_In_ PCONDRV_SERVER Server, _In_ PCONDRV_FILE File,
			       _In_ PIRP Irp, _In_ ULONG Code, _In_ ULONG Output,
			       _In_opt_ PVOID InData, _In_ ULONG InSize,
			       _In_ ULONG OutSize)
{
    PCONDRV_REQUEST Request;

    Request = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Request), CONDRV_TAG);
    if (!Request)
	return STATUS_NO_MEMORY;
    RtlZeroMemory(Request, sizeof(*Request));
    Request->Code = Code;
    Request->Output = Output;
    Request->Irp = Irp;
    Request->InData = InSize ? InData : NULL;
    Request->InSize = InSize;
    Request->OutSize = OutSize;
    Request->ProcessId = PsGetCurrentProcessId();

    Irp->Tail.Overlay.DriverContext[0] = Request;
    Irp->Tail.Overlay.DriverContext[1] = NULL;
    Irp->Tail.Overlay.DriverContext[2] = Server->Console;
    IoSetCancelRoutine(Irp, ConDrvCancelIrp);
    if (Irp->Cancel && IoSetCancelRoutine(Irp, NULL)) {
	Irp->Tail.Overlay.DriverContext[0] = NULL;
	ExFreePoolWithTag(Request, CONDRV_TAG);
	return STATUS_CANCELLED;
    }

    if (!Irp->UserEvent || (File->FileObject->Flags & FO_SYNCHRONOUS_IO)) {
	Irp->Tail.Overlay.DriverContext[1] = (PVOID)1;
	InterlockedIncrement(&File->NoEventIrps);
	if (File->FileObject->Flags & FO_SYNCHRONOUS_IO) {
	    KeClearEvent(&File->FileObject->Event);
	    File->FileObject->Event.Header.Type = SynchronizationEvent;
	}
    }
    IoMarkIrpPending(Irp);
    InsertTailList(&Server->Queue, &Request->Entry);
    ConDrvUpdateServerEvent(Server);
    return STATUS_PENDING;
}

static VOID ConDrvReplyRequest(_In_ PCONDRV_REQUEST Request, _In_ NTSTATUS Status,
			       _In_reads_bytes_(Size) PVOID Data, _In_ ULONG Size,
			       _Inout_ PCONDRV_DEFERRED Deferred)
{
    PIRP Irp = Request->Irp;

    if (Status == STATUS_PENDING)
	Status = STATUS_INVALID_PARAMETER;

    if (Request->Fast) {
	ULONG Copy = min(Request->OutSize, Size);

	if (NT_ERROR(Status) || Request->Abandoned)
	    Copy = 0;
	if (Copy)
	    RtlCopyMemory(Request->OutBuffer, Data, Copy);
	ConDrvFinishFastRequest(Request, Status, Copy);
	return;
    }

    if (Irp) {
	ULONG Copy = min(Request->OutSize, Size);
	ULONG_PTR Information;

	if (NT_ERROR(Status)) {
	    Information = 0;
	} else {
	    if (Copy)
		RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, Data, Copy);
	    Information = (Request->Code == IOCTL_CONDRV_WRITE_FILE) ? Request->InSize : Copy;
	}
	ConDrvDetachIrp(Request, Status, Information, Deferred);
    }
    ConDrvFreeRequest(Request);
}

static VOID ConDrvCollectCtrlTargets(_In_ PCONDRV_CONSOLE Console, _In_ ULONG GroupId,
				     _Out_writes_to_(Max, *Count) PCONDRV_PROCESS_REF Targets,
				     _In_ ULONG Max, _Out_ PULONG Count)
{
    PLIST_ENTRY Entry;

    *Count = 0;
    for (Entry = ConDrvProcessList.Flink; Entry != &ConDrvProcessList && *Count < Max;
	 Entry = Entry->Flink) {
	PCONDRV_PROCESS Attached = CONTAINING_RECORD(Entry, CONDRV_PROCESS, Entry);
	if (Attached->Console != Console || !Attached->CtrlRoutine)
	    continue;
	if (GroupId && Attached->GroupId != GroupId)
	    continue;
	ObReferenceObject(Attached->Process);
	Targets[*Count].Process = Attached->Process;
	Targets[*Count].Routine = Attached->CtrlRoutine;
	(*Count)++;
    }
}

static ULONG ConDrvCountProcesses(_In_ PCONDRV_CONSOLE Console)
{
    PLIST_ENTRY Entry;
    ULONG Count = 0;

    for (Entry = ConDrvProcessList.Flink; Entry != &ConDrvProcessList;
	 Entry = Entry->Flink) {
	if (CONTAINING_RECORD(Entry, CONDRV_PROCESS, Entry)->Console == Console)
	    Count++;
    }
    return Count;
}

static VOID ConDrvStartCtrlThread(_In_ PEPROCESS Process, _In_ ULONGLONG Routine,
				  _In_ ULONG Event)
{
    HANDLE ProcessHandle, ThreadHandle;
    NTSTATUS Status;

    Status = ObOpenObjectByPointer(Process, OBJ_KERNEL_HANDLE, NULL, PROCESS_ALL_ACCESS,
				   *PsProcessType, KernelMode, &ProcessHandle);
    if (!NT_SUCCESS(Status))
	return;
    Status = RtlCreateUserThread(ProcessHandle, NULL, FALSE, 0, 0, 0,
				 (PVOID)(ULONG_PTR)Routine, ULongToPtr(Event),
				 &ThreadHandle, NULL);
    if (NT_SUCCESS(Status))
	ZwClose(ThreadHandle);
    else
	DPRINT1("Console control event %lu not delivered: 0x%08lx\n", Event, Status);
    ZwClose(ProcessHandle);
}

static NTSTATUS ConDrvPropagateCtrl(_In_ PCONDRV_CONSOLE Console, _In_ ULONG Event,
				    _In_ ULONG GroupId, _In_ KIRQL OldIrql)
{
    PCONDRV_PROCESS_REF Targets;
    ULONG Count, Max, Index;

    Max = ConDrvCountProcesses(Console);
    if (!Max) {
	ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	return STATUS_SUCCESS;
    }
    Targets = ExAllocatePoolWithTag(NonPagedPool, Max * sizeof(*Targets), CONDRV_TAG);
    if (!Targets) {
	ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	return STATUS_NO_MEMORY;
    }
    ConDrvCollectCtrlTargets(Console, GroupId, Targets, Max, &Count);
    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);

    for (Index = 0; Index < Count; Index++) {
	ConDrvStartCtrlThread(Targets[Index].Process, Targets[Index].Routine, Event);
	ObDereferenceObject(Targets[Index].Process);
    }
    ExFreePoolWithTag(Targets, CONDRV_TAG);
    return STATUS_SUCCESS;
}

static NTSTATUS ConDrvGetProcessList(_In_ PCONDRV_CONSOLE Console,
				     _Out_writes_bytes_(OutLength) PVOID Buffer,
				     _In_ ULONG OutLength, _Out_ PULONG_PTR Information)
{
    PULONG List = Buffer;
    PLIST_ENTRY Entry;
    ULONG Count;

    *Information = 0;
    if (OutLength < sizeof(ULONG))
	return STATUS_INVALID_PARAMETER;

    Count = ConDrvCountProcesses(Console);
    if (Count * sizeof(ULONG) > OutLength) {
	List[0] = Count;
	*Information = sizeof(ULONG);
	return STATUS_BUFFER_OVERFLOW;
    }

    Count = 0;
    for (Entry = ConDrvProcessList.Flink; Entry != &ConDrvProcessList;
	 Entry = Entry->Flink) {
	PCONDRV_PROCESS Attached = CONTAINING_RECORD(Entry, CONDRV_PROCESS, Entry);
	if (Attached->Console == Console)
	    List[Count++] = HandleToULong(PsGetProcessId(Attached->Process));
    }
    *Information = Count * sizeof(ULONG);
    return STATUS_SUCCESS;
}

static NTSTATUS ConDrvConsoleIoctl(_In_ PCONDRV_FILE File, _In_ PCONDRV_CONSOLE Console,
				   _In_ PIRP Irp, _In_ PIO_STACK_LOCATION Stack,
				   _In_ KIRQL OldIrql, _Out_ PBOOLEAN Unlocked)
{
    ULONG Code = Stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG InLength = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG OutLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;

    *Unlocked = FALSE;

    switch (Code) {
    case IOCTL_CONDRV_CTRL_EVENT: {
	PCONDRV_CTRL_EVENT Event = Irp->AssociatedIrp.SystemBuffer;
	PCONDRV_PROCESS Caller;
	ULONG GroupId;

	if (InLength != sizeof(*Event))
	    return STATUS_INVALID_PARAMETER;
	if (Event->Event != CONDRV_CTRL_C_EVENT &&
	    Event->Event != CONDRV_CTRL_BREAK_EVENT)
	    return STATUS_NOT_IMPLEMENTED;
	Caller = ConDrvFindProcess(PsGetCurrentProcess());
	GroupId = Event->GroupId ? Event->GroupId : (Caller ? Caller->GroupId : 0);
	if (!GroupId)
	    return STATUS_INVALID_PARAMETER;
	*Unlocked = TRUE;
	return ConDrvPropagateCtrl(Console, Event->Event, GroupId, OldIrql);
    }

    case IOCTL_CONDRV_GET_PROCESS_LIST:
	return ConDrvGetProcessList(Console, Irp->AssociatedIrp.SystemBuffer, OutLength,
				    &Irp->IoStatus.Information);

    default: {
	NTSTATUS Status;

	if (!Console->Server || DEVICE_TYPE_FROM_CTL_CODE(Code) != FILE_DEVICE_CONSOLE ||
	    METHOD_FROM_CTL_CODE(Code) != METHOD_BUFFERED) {
	    return STATUS_INVALID_HANDLE;
	}
	KeAcquireSpinLockAtDpcLevel(&Console->Lock);
	Status = ConDrvQueueIrp(Console->Server, File, Irp, Code, 0,
				Irp->AssociatedIrp.SystemBuffer, InLength, OutLength);
	KeReleaseSpinLockFromDpcLevel(&Console->Lock);
	return Status;
    }
    }
}

static NTSTATUS ConDrvScreenIoctl(_In_ PCONDRV_FILE File, _In_ PCONDRV_SCREEN Screen,
				  _In_ PIRP Irp, _In_ PIO_STACK_LOCATION Stack)
{
    ULONG Code = Stack->Parameters.DeviceIoControl.IoControlCode;
    PCONDRV_CONSOLE Console = Screen->Console;
    NTSTATUS Status;

    if (!Console || !Console->Server ||
	DEVICE_TYPE_FROM_CTL_CODE(Code) != FILE_DEVICE_CONSOLE ||
	METHOD_FROM_CTL_CODE(Code) != METHOD_BUFFERED || ConDrvIsBlockingRead(Code)) {
	return STATUS_INVALID_HANDLE;
    }
    KeAcquireSpinLockAtDpcLevel(&Console->Lock);
    Status = ConDrvQueueIrp(Console->Server, File, Irp, Code, Screen->Id,
			    Irp->AssociatedIrp.SystemBuffer,
			    Stack->Parameters.DeviceIoControl.InputBufferLength,
			    Stack->Parameters.DeviceIoControl.OutputBufferLength);
    KeReleaseSpinLockFromDpcLevel(&Console->Lock);
    return Status;
}

static NTSTATUS ConDrvServerGetNext(_In_ PCONDRV_SERVER Server, _Inout_ PUCHAR Buffer,
				    _In_ ULONG InLength, _In_ ULONG OutLength,
				    _Out_ PULONG_PTR Information)
{
    CONDRV_NEXT_REQUEST_PARAMS Params;
    CONDRV_NEXT_REQUEST_REPLY Reply;
    PCONDRV_REQUEST Request = NULL;
    PCONDRV_CONSOLE Console;
    ULONG Releases = 0;
    CONDRV_DEFERRED Deferred;
    KIRQL OldIrql;

    *Information = 0;
    if (InLength < sizeof(Params) || OutLength < sizeof(Reply))
	return STATUS_INVALID_PARAMETER;

    RtlCopyMemory(&Params, Buffer, sizeof(Params));
    RtlZeroMemory(&Reply, sizeof(Reply));
    ConDrvInitDeferred(&Deferred);

    OldIrql = ExAcquireSpinLockShared(&ConDrvLock);
    Console = Server->Console;
    if (!Console) {
	ConDrvUpdateServerEvent(Server);
	ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	return STATUS_INVALID_HANDLE;
    }
    KeAcquireSpinLockAtDpcLevel(&Console->Lock);

    ConDrvSignalConsole(Console, Params.Signal != 0);

    if (Params.Read) {
	if (IsListEmpty(&Server->ReadQueue)) {
	    ConDrvUpdateServerEvent(Server);
	    KeReleaseSpinLockFromDpcLevel(&Console->Lock);
	    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	    return STATUS_INVALID_HANDLE;
	}
	Request = CONTAINING_RECORD(RemoveHeadList(&Server->ReadQueue), CONDRV_REQUEST,
				    Entry);
	while (!IsListEmpty(&Server->ReadQueue))
	    InsertTailList(&Server->Queue, RemoveHeadList(&Server->ReadQueue));
    } else if (Server->Busy) {
	Request = CONTAINING_RECORD(RemoveHeadList(&Server->Queue), CONDRV_REQUEST,
				    Entry);
    }

    if (Request) {
	ConDrvReplyRequest(Request, (NTSTATUS)Params.Status, Buffer + sizeof(Params),
			   InLength - sizeof(Params), &Deferred);
	if (Params.Read) {
	    ConDrvUpdateServerEvent(Server);
	    KeReleaseSpinLockFromDpcLevel(&Console->Lock);
	    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	    RtlCopyMemory(Buffer, &Reply, sizeof(Reply));
	    *Information = sizeof(Reply);
	    ConDrvRunDeferred(&Deferred);
	    return STATUS_SUCCESS;
	}
	Server->Busy = FALSE;
    }

    if (!IsListEmpty(&Server->Queue) && !IsListEmpty(&Server->ReadQueue)) {
	Request = CONTAINING_RECORD(Server->Queue.Flink, CONDRV_REQUEST, Entry);
	if (ConDrvIsBlockingRead(Request->Code)) {
	    PLIST_ENTRY Entry = Server->Queue.Flink;

	    while (Entry != &Server->Queue) {
		PLIST_ENTRY Next = Entry->Flink;

		Request = CONTAINING_RECORD(Entry, CONDRV_REQUEST, Entry);
		if (ConDrvIsBlockingRead(Request->Code)) {
		    RemoveEntryList(Entry);
		    InsertTailList(&Server->ReadQueue, Entry);
		}
		Entry = Next;
	    }
	}
    }

    *Information = sizeof(Reply);
    if (!IsListEmpty(&Server->Queue)) {
	Request = CONTAINING_RECORD(Server->Queue.Flink, CONDRV_REQUEST, Entry);
	if (OutLength - sizeof(Reply) >= Request->InSize) {
	    Reply.Status = STATUS_SUCCESS;
	    Reply.Code = Request->Code;
	    Reply.Output = Request->Output;
	    Reply.OutSize = Request->OutSize;
	    if (Request->InSize)
		RtlCopyMemory(Buffer + sizeof(Reply), Request->InData, Request->InSize);
	    *Information = sizeof(Reply) + Request->InSize;
	    Request->InData = NULL;
	    Request->Delivered = TRUE;
	    Server->DeliveredProcessId = Request->ProcessId;
	    if (Request->Async) {
		PLIST_ENTRY Entry = Request->Entry.Flink;

		Server->PendingBytes -= sizeof(*Request) + Request->InSize;
		Releases = 1;
		while (Entry != &Server->Queue) {
		    PCONDRV_REQUEST Next = CONTAINING_RECORD(Entry, CONDRV_REQUEST,
							      Entry);

		    if (!Next->Async || Next->Code != Request->Code ||
			Next->Output != Request->Output ||
			Next->InSize > OutLength - *Information) {
			break;
		    }
		    RtlCopyMemory(Buffer + *Information, Next->InData, Next->InSize);
		    *Information += Next->InSize;
		    Server->PendingBytes -= sizeof(*Next) + Next->InSize;
		    Entry = Entry->Flink;
		    RemoveEntryList(&Next->Entry);
		    ConDrvFreeRequest(Next);
		    Releases++;
		}
	    }
	    if (ConDrvIsBlockingRead(Request->Code)) {
		RemoveEntryList(&Request->Entry);
		InsertTailList(&Server->ReadQueue, &Request->Entry);
	    } else {
		Server->Busy = TRUE;
	    }
	} else {
	    Reply.Status = STATUS_BUFFER_OVERFLOW;
	    Reply.OutSize = Request->InSize;
	}
    } else {
	Reply.Status = STATUS_PENDING;
    }

    ConDrvUpdateServerEvent(Server);
    while (Releases && Console->RefCount > 1) {
	Console->RefCount--;
	Releases--;
    }
    KeReleaseSpinLockFromDpcLevel(&Console->Lock);
    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);

    if (Releases) {
	OldIrql = ExAcquireSpinLockExclusive(&ConDrvLock);
	while (Releases--)
	    ConDrvDereferenceConsole(Console, &Deferred);
	ExReleaseSpinLockExclusive(&ConDrvLock, OldIrql);
    }

    RtlCopyMemory(Buffer, &Reply, sizeof(Reply));
    ConDrvRunDeferred(&Deferred);
    return STATUS_SUCCESS;
}

static NTSTATUS ConDrvServerIoctl(_In_ PCONDRV_SERVER Server, _In_ PIRP Irp,
				  _In_ PIO_STACK_LOCATION Stack)
{
    ULONG Code = Stack->Parameters.DeviceIoControl.IoControlCode;
    KIRQL OldIrql;

    switch (Code) {
    case IOCTL_CONDRV_GET_NEXT_REQUEST:
	return ConDrvServerGetNext(Server, Irp->AssociatedIrp.SystemBuffer,
				   Stack->Parameters.DeviceIoControl.InputBufferLength,
				   Stack->Parameters.DeviceIoControl.OutputBufferLength,
				   &Irp->IoStatus.Information);

    case IOCTL_CONDRV_CTRL_EVENT: {
	PCONDRV_CTRL_EVENT Event = Irp->AssociatedIrp.SystemBuffer;

	if (Stack->Parameters.DeviceIoControl.InputBufferLength != sizeof(*Event))
	    return STATUS_INVALID_PARAMETER;
	if (Event->Event < CONDRV_CTRL_C_EVENT ||
	    Event->Event > CONDRV_CTRL_SHUTDOWN_EVENT)
	    return STATUS_INVALID_PARAMETER;
	OldIrql = ExAcquireSpinLockShared(&ConDrvLock);
	if (!Server->Console) {
	    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	    return STATUS_INVALID_HANDLE;
	}
	return ConDrvPropagateCtrl(Server->Console, Event->Event, Event->GroupId,
				   OldIrql);
    }

    case IOCTL_CONDRV_SETUP_INPUT:
	return STATUS_NOT_SUPPORTED;

    case IOCTL_CONDRV_GET_CLIENT_PROCESS: {
	PULONG ProcessId = Irp->AssociatedIrp.SystemBuffer;

	if (Stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(*ProcessId))
	    return STATUS_INVALID_PARAMETER;
	OldIrql = ExAcquireSpinLockShared(&ConDrvLock);
	*ProcessId = HandleToULong(Server->DeliveredProcessId);
	ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	Irp->IoStatus.Information = sizeof(*ProcessId);
	return STATUS_SUCCESS;
    }

    case IOCTL_CONDRV_GET_PROCESS_LIST: {
	NTSTATUS Status;

	OldIrql = ExAcquireSpinLockShared(&ConDrvLock);
	if (!Server->Console)
	    Status = STATUS_INVALID_HANDLE;
	else
	    Status =
		ConDrvGetProcessList(Server->Console, Irp->AssociatedIrp.SystemBuffer,
				     Stack->Parameters.DeviceIoControl.OutputBufferLength,
				     &Irp->IoStatus.Information);
	ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	return Status;
    }

    default:
	return STATUS_INVALID_HANDLE;
    }
}

static NTSTATUS ConDrvConnectionIoctl(_In_ PFILE_OBJECT FileObject, _In_ PIRP Irp,
				      _In_ PIO_STACK_LOCATION Stack)
{
    ULONG Code = Stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG InLength = Stack->Parameters.DeviceIoControl.InputBufferLength;
    PCONDRV_PROCESS Attached, Target;
    PEPROCESS Process;
    NTSTATUS Status;
    KIRQL OldIrql;

    switch (Code) {
    case IOCTL_CONDRV_BIND_PID: {
	ULONG Pid;

	if (InLength != sizeof(ULONG))
	    return STATUS_INVALID_PARAMETER;
	Pid = *(PULONG)Irp->AssociatedIrp.SystemBuffer;
	if (Pid == CONDRV_ATTACH_PARENT_PROCESS)
	    Pid = HandleToULong(
		PsGetProcessInheritedFromUniqueProcessId(PsGetCurrentProcess()));
	Status = PsLookupProcessByProcessId(ULongToHandle(Pid), &Process);
	if (!NT_SUCCESS(Status))
	    return STATUS_INVALID_PARAMETER;

	OldIrql = ExAcquireSpinLockExclusive(&ConDrvLock);
	if (ConDrvFindProcess(PsGetCurrentProcess())) {
	    Status = STATUS_INVALID_HANDLE;
	} else {
	    Target = ConDrvFindProcess(Process);
	    if (Target)
		Status = ConDrvAttachProcess(PsGetCurrentProcess(), Target->Console,
					     FileObject);
	    else
		Status = STATUS_ACCESS_DENIED;
	}
	ExReleaseSpinLockExclusive(&ConDrvLock, OldIrql);
	ObDereferenceObject(Process);
	return Status;
    }

    case IOCTL_CONDRV_SET_CTRL_ROUTINE: {
	PCONDRV_CTRL_ROUTINE Ctrl = Irp->AssociatedIrp.SystemBuffer;

	if (InLength != sizeof(*Ctrl))
	    return STATUS_INVALID_PARAMETER;
	OldIrql = ExAcquireSpinLockExclusive(&ConDrvLock);
	Attached = ConDrvFindProcess(PsGetCurrentProcess());
	if (Attached) {
	    Attached->CtrlRoutine = Ctrl->Routine;
	    Attached->GroupId = Ctrl->GroupId;
	    Status = STATUS_SUCCESS;
	} else {
	    Status = STATUS_INVALID_HANDLE;
	}
	ExReleaseSpinLockExclusive(&ConDrvLock, OldIrql);
	return Status;
    }

    case IOCTL_CONDRV_CLIENT_REQUEST: {
	PCONDRV_CLIENT_REQUEST Header = Irp->AssociatedIrp.SystemBuffer;
	PFILE_OBJECT Target;

	if (InLength < sizeof(*Header))
	    return STATUS_INVALID_PARAMETER;
	Status = ObReferenceObjectByHandle(UlongToHandle(Header->Handle),
					   (ACCESS_MASK)((Header->Code >> 14) & 3),
					   *IoFileObjectType, Irp->RequestorMode,
					   (PVOID *)&Target, NULL);
	if (!NT_SUCCESS(Status))
	    return Status;
	/* Only the fast I/O routine serves the request; a console file falls back to its
	 * own IOCTL */
	if (IoGetRelatedDeviceObject(Target) != Stack->DeviceObject || !Target->FsContext)
	    Status = STATUS_INVALID_HANDLE;
	else
	    Status = STATUS_NOT_SUPPORTED;
	ObDereferenceObject(Target);
	return Status;
    }

    default:
	return STATUS_NOT_SUPPORTED;
    }
}

static NTSTATUS ConDrvCompleteDispatch(_In_ PIRP Irp, _In_ NTSTATUS Status)
{
    if (Status != STATUS_PENDING) {
	Irp->IoStatus.Status = Status;
	if (NT_ERROR(Status))
	    Irp->IoStatus.Information = 0;
	IoCompleteRequest(Irp, IO_NO_INCREMENT);
    }
    return Status;
}

static BOOLEAN ConDrvNameIs(_In_ PCUNICODE_STRING Name, _In_ PCUNICODE_STRING Expected)
{
    return RtlEqualUnicodeString(Name, Expected, TRUE);
}

static NTAPI NTSTATUS ConDrvDispatchCreate(_In_ PDEVICE_OBJECT DeviceObject,
					   _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT FileObject = Stack->FileObject;
    PUNICODE_STRING Name = &FileObject->FileName;
    PCONDRV_FILE Related = FileObject->RelatedFileObject ?
				FileObject->RelatedFileObject->FsContext :
				NULL;
    ACCESS_MASK Access = Stack->Parameters.Create.SecurityContext->DesiredAccess;
    PEPROCESS Process = PsGetCurrentProcess();
    PCONDRV_PROCESS Attached;
    PCONDRV_SERVER Server = NULL;
    CONDRV_DEFERRED Deferred;
    NTSTATUS Status = STATUS_SUCCESS;
    PCONDRV_FILE File;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    File = ExAllocatePoolWithTag(NonPagedPool, sizeof(*File), CONDRV_TAG);
    if (!File)
	return ConDrvCompleteDispatch(Irp, STATUS_NO_MEMORY);
    RtlZeroMemory(File, sizeof(*File));
    File->FileObject = FileObject;
    InitializeListHead(&File->MirrorEntry);

    if (!Related && ConDrvNameIs(Name, &ConDrvNameServer)) {
	Server = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Server), CONDRV_TAG);
	if (!Server) {
	    ExFreePoolWithTag(File, CONDRV_TAG);
	    return ConDrvCompleteDispatch(Irp, STATUS_NO_MEMORY);
	}
	RtlZeroMemory(Server, sizeof(*Server));
	InitializeListHead(&Server->Queue);
	InitializeListHead(&Server->ReadQueue);
	Server->FileObject = FileObject;
	Server->Process = Process;
    }

    if (Access & GENERIC_READ)
	Access |= FILE_READ_DATA;
    if (Access & GENERIC_WRITE)
	Access |= FILE_WRITE_DATA;

    ConDrvInitDeferred(&Deferred);
    OldIrql = ExAcquireSpinLockExclusive(&ConDrvLock);
    Attached = ConDrvFindProcess(Process);

    if (Related && !Name->Length) {
	Status = STATUS_NOT_FOUND;
    } else if (Related) {
	if (Related->Type == ConDrvFileServer &&
	    ConDrvNameIs(Name, &ConDrvNameRelReference)) {
	    if (Related->Server->Console) {
		Status = STATUS_INVALID_HANDLE;
	    } else {
		File->Type = ConDrvFileConsole;
		File->Console = ConDrvCreateConsole(Related->Server);
		if (!File->Console)
		    Status = STATUS_NO_MEMORY;
	    }
	} else if (Related->Type == ConDrvFileConsole &&
		   ConDrvNameIs(Name, &ConDrvNameRelConnection)) {
	    File->Type = ConDrvFileConnection;
	    Status = ConDrvAttachProcess(Process, Related->Console, FileObject);
	} else if (Related->Type == ConDrvFileConnection &&
		   ConDrvNameIs(Name, &ConDrvNameRelReference)) {
	    if (!Attached) {
		Status = STATUS_INVALID_HANDLE;
	    } else {
		File->Type = ConDrvFileConsole;
		File->Console = Attached->Console;
		File->Console->RefCount++;
	    }
	} else {
	    Status = STATUS_OBJECT_NAME_NOT_FOUND;
	}
    } else if (Server) {
	File->Type = ConDrvFileServer;
	File->Server = Server;
    } else if (ConDrvNameIs(Name, &ConDrvNameConnection)) {
	File->Type = ConDrvFileConnection;
    } else if (ConDrvNameIs(Name, &ConDrvNameInput)) {
	File->Type = ConDrvFileInput;
    } else if (ConDrvNameIs(Name, &ConDrvNameOutput)) {
	File->Type = ConDrvFileOutput;
    } else if (ConDrvNameIs(Name, &ConDrvNameCurrentIn)) {
	if (!Attached) {
	    Status = STATUS_INVALID_HANDLE;
	} else {
	    File->Type = ConDrvFileConsole;
	    File->Console = Attached->Console;
	    File->Console->RefCount++;
	}
    } else if (ConDrvNameIs(Name, &ConDrvNameCurrentOut)) {
	if (!Attached || !Attached->Console->Active) {
	    Status = STATUS_INVALID_HANDLE;
	} else {
	    File->Type = ConDrvFileScreen;
	    File->Screen = Attached->Console->Active;
	    File->Screen->RefCount++;
	}
    } else if (ConDrvNameIs(Name, &ConDrvNameScreenBuffer)) {
	if (!Attached) {
	    Status = STATUS_INVALID_HANDLE;
	} else {
	    File->Type = ConDrvFileScreen;
	    File->Screen = ConDrvCreateScreen(Attached->Console);
	    if (!File->Screen)
		Status = STATUS_NO_MEMORY;
	}
    } else if (!Name->Length || ConDrvNameIs(Name, &ConDrvNameRoot) ||
	       ConDrvNameIs(Name, &ConDrvNameConsole)) {
	BOOLEAN IsOutput = (Access & FILE_WRITE_DATA) != 0;

	if (!Attached) {
	    Status = STATUS_INVALID_HANDLE;
	} else if (IsOutput && (Access & FILE_READ_DATA)) {
	    Status = STATUS_INVALID_PARAMETER;
	} else if (IsOutput) {
	    if (!Attached->Console->Active) {
		Status = STATUS_INVALID_HANDLE;
	    } else {
		File->Type = ConDrvFileScreen;
		File->Screen = Attached->Console->Active;
		File->Screen->RefCount++;
	    }
	} else {
	    File->Type = ConDrvFileConsole;
	    File->Console = Attached->Console;
	    File->Console->RefCount++;
	}
    } else {
	Status = STATUS_OBJECT_NAME_NOT_FOUND;
    }

    if (NT_SUCCESS(Status)) {
	switch (File->Type) {
	case ConDrvFileConsole:
	    ConDrvSetMirror(File, File->Console);
	    break;
	case ConDrvFileScreen:
	    ConDrvSetMirror(File, File->Screen->Console);
	    break;
	case ConDrvFileInput:
	case ConDrvFileOutput:
	    ConDrvSetMirror(File, Attached ? Attached->Console : NULL);
	    break;
	default:
	    break;
	}
	if (File->Type != ConDrvFileServer && File->Type != ConDrvFileConnection) {
	    if (FileObject->Flags & FO_SYNCHRONOUS_IO) {
		/* A synchronous handle waits on its own input event; the file event
		 * belongs to the I/O manager */
		KeInitializeEvent(&File->WaitEvent, NotificationEvent, FALSE);
		FileObject->FsContext2 = &File->WaitEvent;
		FileObject->Flags |= FO_INDIRECT_WAIT_OBJECT;
	    } else {
		KeInitializeEvent(&FileObject->Event, SynchronizationEvent, FALSE);
		File->Opening = TRUE;
	    }
	    ConDrvSyncFileEvent(File);
	}
    }
    ExReleaseSpinLockExclusive(&ConDrvLock, OldIrql);
    ConDrvRunDeferred(&Deferred);

    if (!NT_SUCCESS(Status)) {
	if (Server)
	    ExFreePoolWithTag(Server, CONDRV_TAG);
	ExFreePoolWithTag(File, CONDRV_TAG);
	return ConDrvCompleteDispatch(Irp, Status);
    }

    FileObject->FsContext = File;
    Irp->IoStatus.Information = FILE_OPENED;
    if (File->Type == ConDrvFileServer) {
	FileObject->Flags &= ~(FO_SYNCHRONOUS_IO | FO_ALERTABLE_IO);
	FileObject->Flags |= FO_SKIP_SET_EVENT;
	KeClearEvent(&FileObject->Event);
    } else if (File->Type != ConDrvFileConnection) {
	Irp->IoStatus.Status = STATUS_SUCCESS;
	IoMarkIrpPending(Irp);
	IoCompleteRequest(Irp, IO_NO_INCREMENT);
	FileObject->Flags |= FO_SKIP_SET_EVENT;
	return STATUS_PENDING;
    }

    return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);
}

static NTAPI NTSTATUS ConDrvDispatchCleanup(_In_ PDEVICE_OBJECT DeviceObject,
					    _Inout_ PIRP Irp)
{
    PFILE_OBJECT FileObject = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    PCONDRV_FILE File = FileObject->FsContext;
    CONDRV_DEFERRED Deferred;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (!File)
	return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);

    ConDrvInitDeferred(&Deferred);
    OldIrql = ExAcquireSpinLockExclusive(&ConDrvLock);
    if (File->Type == ConDrvFileServer) {
	PCONDRV_CONSOLE Console = File->Server->Console;

	if (Console) {
	    PLIST_ENTRY Entry;

	    for (Entry = ConDrvProcessList.Flink; Entry != &ConDrvProcessList;
		 Entry = Entry->Flink) {
		PCONDRV_PROCESS Attached = CONTAINING_RECORD(Entry, CONDRV_PROCESS,
							      Entry);
		if (Attached->Console == Console &&
		    Attached->Process != File->Server->Process)
		    ConDrvDeferProcess(Attached->Process, TRUE, &Deferred);
	    }
	}
	ConDrvDisconnectServer(File->Server, &Deferred);
    } else if (File->Type == ConDrvFileConnection) {
	ConDrvDetachConnection(FileObject, &Deferred);
    }
    ExReleaseSpinLockExclusive(&ConDrvLock, OldIrql);
    ConDrvRunDeferred(&Deferred);

    return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);
}

static NTAPI NTSTATUS ConDrvDispatchClose(_In_ PDEVICE_OBJECT DeviceObject,
					  _Inout_ PIRP Irp)
{
    PFILE_OBJECT FileObject = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    PCONDRV_FILE File = FileObject->FsContext;
    CONDRV_DEFERRED Deferred;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (!File)
	return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);

    ConDrvInitDeferred(&Deferred);
    OldIrql = ExAcquireSpinLockExclusive(&ConDrvLock);
    ConDrvSetMirror(File, NULL);
    switch (File->Type) {
    case ConDrvFileServer:
	ConDrvDisconnectServer(File->Server, &Deferred);
	File->Server->FileObject = NULL;
	if (File->Server->Scratch)
	    ExFreePoolWithTag(File->Server->Scratch, CONDRV_TAG);
	ExFreePoolWithTag(File->Server, CONDRV_TAG);
	break;
    case ConDrvFileConsole:
	ConDrvDereferenceConsole(File->Console, &Deferred);
	break;
    case ConDrvFileScreen:
	ConDrvCloseScreen(File->Screen);
	break;
    case ConDrvFileConnection:
	ConDrvDetachConnection(FileObject, &Deferred);
	break;
    default:
	break;
    }
    FileObject->FsContext = NULL;
    ExReleaseSpinLockExclusive(&ConDrvLock, OldIrql);
    ConDrvRunDeferred(&Deferred);

    ExFreePoolWithTag(File, CONDRV_TAG);
    return ConDrvCompleteDispatch(Irp, STATUS_SUCCESS);
}

static PCONDRV_CONSOLE ConDrvResolveInput(_In_ PCONDRV_FILE File)
{
    PCONDRV_CONSOLE Console;

    Console = ConDrvCurrentConsole();
    if (File->Type == ConDrvFileConsole)
	return (File->Console == Console) ? Console : NULL;
    return Console;
}

static PCONDRV_SCREEN ConDrvResolveOutput(_In_ PCONDRV_FILE File)
{
    PCONDRV_CONSOLE Console;

    if (File->Type == ConDrvFileScreen) {
	if (!File->Screen->Console || File->Screen->Console != ConDrvCurrentConsole())
	    return NULL;
	return File->Screen;
    }
    Console = ConDrvCurrentConsole();
    if (!Console)
	return NULL;
    if (File->Screen && File->Screen->Console == Console)
	return File->Screen;
    return Console->Active;
}

static KIRQL ConDrvAcquireForFile(_In_ PCONDRV_FILE File)
{
    KIRQL OldIrql;

    for (;;) {
	OldIrql = ExAcquireSpinLockShared(&ConDrvLock);
	if ((File->Type != ConDrvFileInput && File->Type != ConDrvFileOutput) ||
	    File->Mirror == ConDrvCurrentConsole()) {
	    return OldIrql;
	}
	ExReleaseSpinLockShared(&ConDrvLock, OldIrql);

	OldIrql = ExAcquireSpinLockExclusive(&ConDrvLock);
	ConDrvSetMirror(File, ConDrvCurrentConsole());
	ConDrvUpdateFileEvent(File);
	ExReleaseSpinLockExclusive(&ConDrvLock, OldIrql);
    }
}

static VOID ConDrvUpdateFileEventShared(_In_ PCONDRV_FILE File, _In_ BOOLEAN Sync)
{
    PCONDRV_CONSOLE Mirror = File->Mirror;

    if (Mirror)
	KeAcquireSpinLockAtDpcLevel(&Mirror->Lock);
    if (Sync)
	ConDrvSyncFileEvent(File);
    else
	ConDrvUpdateFileEvent(File);
    if (Mirror)
	KeReleaseSpinLockFromDpcLevel(&Mirror->Lock);
}

static NTSTATUS ConDrvActivate(_In_ PCONDRV_FILE File)
{
    PCONDRV_SCREEN Screen;
    NTSTATUS Status;
    KIRQL OldIrql;

    OldIrql = ExAcquireSpinLockExclusive(&ConDrvLock);
    if (File->Type == ConDrvFileOutput)
	ConDrvSetMirror(File, ConDrvCurrentConsole());
    Screen = ConDrvResolveOutput(File);
    if (!Screen || !Screen->Console) {
	Status = STATUS_INVALID_HANDLE;
    } else {
	ConDrvSetActive(Screen->Console, Screen);
	Status = STATUS_SUCCESS;
    }
    ConDrvUpdateFileEvent(File);
    ExReleaseSpinLockExclusive(&ConDrvLock, OldIrql);
    return Status;
}

static NTAPI NTSTATUS ConDrvDispatchDeviceControl(_In_ PDEVICE_OBJECT DeviceObject,
						  _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PCONDRV_FILE File = Stack->FileObject->FsContext;
    BOOLEAN Unlocked = FALSE;
    NTSTATUS Status;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    if (!File)
	return ConDrvCompleteDispatch(Irp, STATUS_INVALID_HANDLE);

    switch (File->Type) {
    case ConDrvFileServer:
	Status = ConDrvServerIoctl(File->Server, Irp, Stack);
	if (Status != STATUS_PENDING) {
	    PCONDRV_CONSOLE Console;

	    OldIrql = ExAcquireSpinLockShared(&ConDrvLock);
	    Console = File->Server->Console;
	    if (Console)
		KeAcquireSpinLockAtDpcLevel(&Console->Lock);
	    ConDrvUpdateServerEvent(File->Server);
	    if (Console)
		KeReleaseSpinLockFromDpcLevel(&Console->Lock);
	    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	}
	return ConDrvCompleteDispatch(Irp, Status);

    case ConDrvFileConnection:
	return ConDrvCompleteDispatch(Irp, ConDrvConnectionIoctl(Stack->FileObject, Irp,
								 Stack));

    case ConDrvFileConsole:
    case ConDrvFileInput: {
	PCONDRV_CONSOLE Console;

	OldIrql = ConDrvAcquireForFile(File);
	Console = ConDrvResolveInput(File);
	if (!Console)
	    Status = STATUS_INVALID_HANDLE;
	else
	    Status = ConDrvConsoleIoctl(File, Console, Irp, Stack, OldIrql, &Unlocked);
	if (!Unlocked) {
	    ConDrvUpdateFileEventShared(File, FALSE);
	    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	}
	return ConDrvCompleteDispatch(Irp, Status);
    }

    case ConDrvFileScreen:
    case ConDrvFileOutput: {
	PCONDRV_SCREEN Screen;

	if (Stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_CONDRV_ACTIVATE)
	    return ConDrvCompleteDispatch(Irp, ConDrvActivate(File));

	OldIrql = ConDrvAcquireForFile(File);
	Screen = ConDrvResolveOutput(File);
	Status = Screen ? ConDrvScreenIoctl(File, Screen, Irp, Stack) :
			  STATUS_INVALID_HANDLE;
	ConDrvUpdateFileEventShared(File, FALSE);
	ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	return ConDrvCompleteDispatch(Irp, Status);
    }

    default:
	return ConDrvCompleteDispatch(Irp, STATUS_INVALID_DEVICE_REQUEST);
    }
}

static NTAPI NTSTATUS ConDrvDispatchRead(_In_ PDEVICE_OBJECT DeviceObject,
					 _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PCONDRV_FILE File = Stack->FileObject->FsContext;
    PCONDRV_CONSOLE Console;
    NTSTATUS Status;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    if (!File || (File->Type != ConDrvFileConsole && File->Type != ConDrvFileInput))
	return ConDrvCompleteDispatch(Irp, STATUS_OBJECT_TYPE_MISMATCH);

    OldIrql = ConDrvAcquireForFile(File);
    Console = ConDrvResolveInput(File);
    if (!Console || !Console->Server) {
	Status = STATUS_INVALID_HANDLE;
    } else {
	KeAcquireSpinLockAtDpcLevel(&Console->Lock);
	Status = ConDrvQueueIrp(Console->Server, File, Irp, IOCTL_CONDRV_READ_FILE, 0,
				NULL, 0, Stack->Parameters.Read.Length);
	KeReleaseSpinLockFromDpcLevel(&Console->Lock);
    }
    ConDrvUpdateFileEventShared(File, FALSE);
    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
    return ConDrvCompleteDispatch(Irp, Status);
}

static NTAPI NTSTATUS ConDrvDispatchWrite(_In_ PDEVICE_OBJECT DeviceObject,
					  _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PCONDRV_FILE File = Stack->FileObject->FsContext;
    ULONG Length = Stack->Parameters.Write.Length;
    PCONDRV_REQUEST Behind = NULL;
    PCONDRV_SCREEN Screen;
    NTSTATUS Status;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    if (!File || (File->Type != ConDrvFileScreen && File->Type != ConDrvFileOutput))
	return ConDrvCompleteDispatch(Irp, STATUS_OBJECT_TYPE_MISMATCH);

    if (Length && Length <= CONDRV_WRITE_BEHIND_LIMIT) {
	Behind = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Behind) + Length,
				       CONDRV_TAG);
	if (Behind) {
	    RtlZeroMemory(Behind, sizeof(*Behind));
	    Behind->Code = IOCTL_CONDRV_WRITE_FILE;
	    Behind->InData = Behind + 1;
	    Behind->InSize = Length;
	    RtlCopyMemory(Behind->InData, Irp->AssociatedIrp.SystemBuffer, Length);
	}
    }

    OldIrql = ConDrvAcquireForFile(File);
    Screen = ConDrvResolveOutput(File);
    if (!Screen || !Screen->Console || !Screen->Console->Server) {
	Status = STATUS_INVALID_HANDLE;
    } else {
	PCONDRV_CONSOLE Console = Screen->Console;

	KeAcquireSpinLockAtDpcLevel(&Console->Lock);
	if (Behind)
	    Behind->Output = Screen->Id;
	if (Behind && ConDrvQueueWriteBehind(Console->Server, Behind)) {
	    Behind = NULL;
	    Irp->IoStatus.Information = Length;
	    Status = STATUS_SUCCESS;
	} else {
	    Status = ConDrvQueueIrp(Console->Server, File, Irp, IOCTL_CONDRV_WRITE_FILE,
				    Screen->Id, Irp->AssociatedIrp.SystemBuffer, Length,
				    0);
	}
	KeReleaseSpinLockFromDpcLevel(&Console->Lock);
    }
    ConDrvUpdateFileEventShared(File, FALSE);
    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
    if (Behind)
	ExFreePoolWithTag(Behind, CONDRV_TAG);
    return ConDrvCompleteDispatch(Irp, Status);
}

static NTAPI NTSTATUS ConDrvDispatchFlush(_In_ PDEVICE_OBJECT DeviceObject,
					  _Inout_ PIRP Irp)
{
    PCONDRV_FILE File = IoGetCurrentIrpStackLocation(Irp)->FileObject->FsContext;
    PCONDRV_CONSOLE Console;
    NTSTATUS Status;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    if (!File || (File->Type != ConDrvFileConsole && File->Type != ConDrvFileInput))
	return ConDrvCompleteDispatch(Irp, STATUS_OBJECT_TYPE_MISMATCH);

    OldIrql = ConDrvAcquireForFile(File);
    Console = ConDrvResolveInput(File);
    if (!Console || !Console->Server) {
	Status = STATUS_INVALID_HANDLE;
    } else {
	KeAcquireSpinLockAtDpcLevel(&Console->Lock);
	ConDrvQueueNotify(Console->Server, IOCTL_CONDRV_FLUSH, 0);
	KeReleaseSpinLockFromDpcLevel(&Console->Lock);
	Status = STATUS_SUCCESS;
    }
    ConDrvUpdateFileEventShared(File, FALSE);
    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
    return ConDrvCompleteDispatch(Irp, Status);
}

static NTAPI NTSTATUS ConDrvDispatchQueryVolume(_In_ PDEVICE_OBJECT DeviceObject,
						_Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PFILE_FS_DEVICE_INFORMATION Info = Irp->AssociatedIrp.SystemBuffer;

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

static NTAPI NTSTATUS ConDrvDispatchInvalid(_In_ PDEVICE_OBJECT DeviceObject,
					    _Inout_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Information = 0;
    return ConDrvCompleteDispatch(Irp, STATUS_INVALID_DEVICE_REQUEST);
}

static BOOLEAN ConDrvFastIoServer(_In_ PCONDRV_SERVER Server, _In_opt_ PVOID InputBuffer,
				  _In_ ULONG InputBufferLength,
				  _Out_opt_ PVOID OutputBuffer,
				  _In_ ULONG OutputBufferLength, _In_ ULONG IoControlCode,
				  _Out_ PIO_STATUS_BLOCK IoStatus)
{
    KPROCESSOR_MODE PreviousMode = ExGetPreviousMode();
    ULONG Size = max(InputBufferLength, OutputBufferLength);
    ULONG_PTR Information = 0;
    BOOLEAN Scratch = FALSE;
    PUCHAR Buffer;
    NTSTATUS Status;

    if (IoControlCode != IOCTL_CONDRV_GET_NEXT_REQUEST || !Size)
	return FALSE;

    if (!InterlockedExchange(&Server->ScratchBusy, 1)) {
	if (Server->ScratchSize < Size) {
	    if (Server->Scratch)
		ExFreePoolWithTag(Server->Scratch, CONDRV_TAG);
	    Server->Scratch = ExAllocatePoolWithTag(NonPagedPool, Size, CONDRV_TAG);
	    Server->ScratchSize = Server->Scratch ? Size : 0;
	}
	if (Server->Scratch)
	    Scratch = TRUE;
	else
	    InterlockedExchange(&Server->ScratchBusy, 0);
    }
    Buffer = Scratch ? Server->Scratch :
		       ExAllocatePoolWithTag(NonPagedPool, Size, CONDRV_TAG);
    if (!Buffer)
	return FALSE;

    Status = STATUS_SUCCESS;
    __try {
	if (PreviousMode != KernelMode) {
	    if (InputBufferLength)
		ProbeForRead(InputBuffer, InputBufferLength, sizeof(UCHAR));
	    if (OutputBufferLength)
		ProbeForWrite(OutputBuffer, OutputBufferLength, sizeof(UCHAR));
	}
	if (InputBufferLength)
	    RtlCopyMemory(Buffer, InputBuffer, InputBufferLength);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
	Status = GetExceptionCode();
    }

    if (NT_SUCCESS(Status))
	Status = ConDrvServerGetNext(Server, Buffer, InputBufferLength,
				     OutputBufferLength, &Information);
    if (NT_ERROR(Status))
	Information = 0;
    if (Information) {
	__try {
	    RtlCopyMemory(OutputBuffer, Buffer, Information);
	} __except (EXCEPTION_EXECUTE_HANDLER) {
	    Status = GetExceptionCode();
	    Information = 0;
	}
    }

    if (Scratch)
	InterlockedExchange(&Server->ScratchBusy, 0);
    else
	ExFreePoolWithTag(Buffer, CONDRV_TAG);

    IoStatus->Status = Status;
    IoStatus->Information = Information;
    return TRUE;
}

static FAST_IO_DEVICE_CONTROL ConDrvFastIoDeviceControl;

static BOOLEAN ConDrvFastIoClientRequest(_In_opt_ PVOID InputBuffer,
					 _In_ ULONG InputBufferLength,
					 _Out_opt_ PVOID OutputBuffer,
					 _In_ ULONG OutputBufferLength,
					 _Out_ PIO_STATUS_BLOCK IoStatus,
					 _In_ PDEVICE_OBJECT DeviceObject)
{
    KPROCESSOR_MODE PreviousMode = ExGetPreviousMode();
    CONDRV_CLIENT_REQUEST Header;
    PFILE_OBJECT Target;
    PCONDRV_FILE File;
    NTSTATUS Status = STATUS_SUCCESS;

    IoStatus->Information = 0;
    if (InputBufferLength < sizeof(Header)) {
	IoStatus->Status = STATUS_INVALID_PARAMETER;
	return TRUE;
    }

    __try {
	if (PreviousMode != KernelMode)
	    ProbeForRead(InputBuffer, sizeof(Header), sizeof(UCHAR));
	RtlCopyMemory(&Header, InputBuffer, sizeof(Header));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
	Status = GetExceptionCode();
    }

    if (NT_SUCCESS(Status)) {
	Status = ObReferenceObjectByHandle(UlongToHandle(Header.Handle),
					   (ACCESS_MASK)((Header.Code >> 14) & 3),
					   *IoFileObjectType, PreviousMode,
					   (PVOID *)&Target, NULL);
    }
    if (!NT_SUCCESS(Status)) {
	IoStatus->Status = Status;
	return TRUE;
    }

    File = Target->FsContext;
    if (IoGetRelatedDeviceObject(Target) != DeviceObject || !File) {
	IoStatus->Status = STATUS_INVALID_HANDLE;
    } else if (File->Type == ConDrvFileConnection || File->Type == ConDrvFileServer ||
	       !ConDrvFastIoDeviceControl(Target, TRUE,
					  (PUCHAR)InputBuffer + sizeof(Header),
					  InputBufferLength - sizeof(Header),
					  OutputBuffer, OutputBufferLength, Header.Code,
					  IoStatus, DeviceObject)) {
	IoStatus->Status = STATUS_NOT_SUPPORTED;
	IoStatus->Information = 0;
    }

    ObDereferenceObject(Target);
    return TRUE;
}

static NTAPI BOOLEAN ConDrvFastIoDeviceControl(
    _In_ PFILE_OBJECT FileObject, _In_ BOOLEAN Wait, _In_opt_ PVOID InputBuffer,
    _In_ ULONG InputBufferLength, _Out_opt_ PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength, _In_ ULONG IoControlCode,
    _Out_ PIO_STATUS_BLOCK IoStatus, _In_ PDEVICE_OBJECT DeviceObject)
{
    PCONDRV_FILE File = FileObject->FsContext;
    KPROCESSOR_MODE PreviousMode = ExGetPreviousMode();
    PCONDRV_REQUEST Request;
    PCONDRV_CONSOLE Console = NULL;
    ULONG_PTR Information = 0;
    BOOLEAN Queued = FALSE;
    LARGE_INTEGER Timeout;
    ULONG InSpace;
    NTSTATUS Status;
    ULONG Output = 0;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(Wait);
    UNREFERENCED_PARAMETER(DeviceObject);

    if (!File)
	return FALSE;
    if (File->Type == ConDrvFileConnection) {
	if (IoControlCode != IOCTL_CONDRV_CLIENT_REQUEST)
	    return FALSE;
	return ConDrvFastIoClientRequest(InputBuffer, InputBufferLength, OutputBuffer,
					 OutputBufferLength, IoStatus, DeviceObject);
    }
    if (File->Type == ConDrvFileServer) {
	return ConDrvFastIoServer(File->Server, InputBuffer, InputBufferLength,
				  OutputBuffer, OutputBufferLength, IoControlCode,
				  IoStatus);
    }
    if (DEVICE_TYPE_FROM_CTL_CODE(IoControlCode) != FILE_DEVICE_CONSOLE ||
	METHOD_FROM_CTL_CODE(IoControlCode) != METHOD_BUFFERED ||
	ConDrvIsBlockingRead(IoControlCode) || IoControlCode == IOCTL_CONDRV_CTRL_EVENT) {
	return FALSE;
    }
    if (InputBufferLength > MAXUSHORT * 0x100 || OutputBufferLength > MAXUSHORT * 0x100)
	return FALSE;
    if (IoControlCode == IOCTL_CONDRV_ACTIVATE &&
	(File->Type == ConDrvFileScreen || File->Type == ConDrvFileOutput)) {
	Status = ConDrvActivate(File);
	OldIrql = ExAcquireSpinLockShared(&ConDrvLock);
	ConDrvUpdateFileEventShared(File, TRUE);
	ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	IoStatus->Status = Status;
	IoStatus->Information = 0;
	return TRUE;
    }

    InSpace = ALIGN_UP_BY(InputBufferLength, sizeof(ULONGLONG));
    Request = ExAllocatePoolWithTag(NonPagedPool,
				    sizeof(*Request) + InSpace + OutputBufferLength,
				    CONDRV_TAG);
    if (!Request)
	return FALSE;
    RtlZeroMemory(Request, sizeof(*Request));
    Request->ProcessId = PsGetCurrentProcessId();
    if (InputBufferLength)
	Request->InData = Request + 1;
    if (OutputBufferLength)
	Request->OutBuffer = (PUCHAR)(Request + 1) + InSpace;

    Status = STATUS_SUCCESS;
    __try {
	if (PreviousMode != KernelMode) {
	    if (InputBufferLength)
		ProbeForRead(InputBuffer, InputBufferLength, sizeof(UCHAR));
	    if (OutputBufferLength)
		ProbeForWrite(OutputBuffer, OutputBufferLength, sizeof(UCHAR));
	}
	if (InputBufferLength)
	    RtlCopyMemory(Request->InData, InputBuffer, InputBufferLength);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
	Status = GetExceptionCode();
    }

    if (NT_SUCCESS(Status)) {
	OldIrql = ConDrvAcquireForFile(File);
	if (File->Type == ConDrvFileConsole || File->Type == ConDrvFileInput) {
	    Console = ConDrvResolveInput(File);
	    if (!Console) {
		Status = STATUS_INVALID_HANDLE;
	    } else if (IoControlCode == IOCTL_CONDRV_GET_PROCESS_LIST) {
		Status = ConDrvGetProcessList(Console, Request->OutBuffer,
					      OutputBufferLength, &Information);
		Console = NULL;
	    }
	} else {
	    PCONDRV_SCREEN Screen = ConDrvResolveOutput(File);

	    if (!Screen || !Screen->Console) {
		Status = STATUS_INVALID_HANDLE;
	    } else {
		Console = Screen->Console;
		Output = Screen->Id;
	    }
	}

	if (Console) {
	    PCONDRV_SERVER Server;

	    KeAcquireSpinLockAtDpcLevel(&Console->Lock);
	    Server = Console->Server;
	    if (!Server) {
		Status = STATUS_INVALID_HANDLE;
	    } else {
		Request->Code = IoControlCode;
		Request->Output = Output;
		Request->InSize = InputBufferLength;
		Request->OutSize = OutputBufferLength;
		if ((IoControlCode == IOCTL_CONDRV_WRITE_CONSOLE ||
		     IoControlCode == IOCTL_CONDRV_WRITE_FILE) &&
		    InputBufferLength && !OutputBufferLength &&
		    ConDrvQueueWriteBehind(Server, Request)) {
		    Request = NULL;
		} else {
		    Request->Fast = TRUE;
		    KeInitializeEvent(&Request->Done, NotificationEvent, FALSE);
		    InsertTailList(&Server->Queue, &Request->Entry);
		    ConDrvUpdateServerEvent(Server);
		    Queued = TRUE;
		}
	    }
	    KeReleaseSpinLockFromDpcLevel(&Console->Lock);
	}
	ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
    }

    if (Queued) {
	KeEnterCriticalRegion();
	for (;;) {
	    Timeout.QuadPart = -10000000LL;
	    if (KeWaitForSingleObject(&Request->Done, Executive, KernelMode, FALSE,
				      &Timeout) == STATUS_SUCCESS)
		break;
	    if (!PsIsThreadTerminating(PsGetCurrentThread()))
		continue;
	    OldIrql = ExAcquireSpinLockShared(&ConDrvLock);
	    if (KeReadStateEvent(&Request->Done)) {
		ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
		break;
	    }
	    KeAcquireSpinLockAtDpcLevel(&Console->Lock);
	    if (KeReadStateEvent(&Request->Done)) {
		KeReleaseSpinLockFromDpcLevel(&Console->Lock);
		ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
		break;
	    }
	    if (Request->Delivered) {
		Request->Abandoned = TRUE;
	    } else {
		RemoveEntryList(&Request->Entry);
		ConDrvFreeRequest(Request);
	    }
	    KeReleaseSpinLockFromDpcLevel(&Console->Lock);
	    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);
	    Request = NULL;
	    Status = STATUS_THREAD_IS_TERMINATING;
	    break;
	}
	KeLeaveCriticalRegion();

	if (Request) {
	    Status = Request->Status;
	    Information = Request->Information;
	}
    }

    if (NT_ERROR(Status))
	Information = 0;
    if (Request && Information && Request->OutBuffer) {
	__try {
	    RtlCopyMemory(OutputBuffer, Request->OutBuffer, Information);
	} __except (EXCEPTION_EXECUTE_HANDLER) {
	    Status = GetExceptionCode();
	    Information = 0;
	}
    }
    if (Request)
	ConDrvFreeRequest(Request);

    OldIrql = ExAcquireSpinLockShared(&ConDrvLock);
    ConDrvUpdateFileEventShared(File, TRUE);
    ExReleaseSpinLockShared(&ConDrvLock, OldIrql);

    IoStatus->Status = Status;
    IoStatus->Information = Information;
    return TRUE;
}

static FAST_IO_DISPATCH ConDrvFastIoDispatch;

static VOID ConDrvCreateLink(_In_ PCWSTR Link, _In_ PCWSTR Target)
{
    UNICODE_STRING LinkName, TargetName;

    RtlInitUnicodeString(&LinkName, Link);
    RtlInitUnicodeString(&TargetName, Target);
    IoCreateSymbolicLink(&LinkName, &TargetName);
}

NTAPI NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject,
			   _In_ PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING DeviceName = RTL_CONSTANT_STRING(L"\\Device\\ConDrv");
    PDEVICE_OBJECT DeviceObject;
    NTSTATUS Status;
    ULONG Index;

    UNREFERENCED_PARAMETER(RegistryPath);

    ConDrvLock = 0;
    InitializeListHead(&ConDrvProcessList);
    for (Index = 0; Index < CONDRV_PROCESS_BUCKETS; Index++)
	InitializeListHead(&ConDrvProcessHash[Index]);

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
    ConDrvFastIoDispatch.SizeOfFastIoDispatch = sizeof(ConDrvFastIoDispatch);
    ConDrvFastIoDispatch.FastIoDeviceControl = ConDrvFastIoDeviceControl;
    DriverObject->FastIoDispatch = &ConDrvFastIoDispatch;

    Status = IoCreateDevice(DriverObject, 0, &DeviceName, FILE_DEVICE_CONSOLE,
			    FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL, FALSE,
			    &DeviceObject);
    if (!NT_SUCCESS(Status))
	return Status;
    DeviceObject->Flags |= DO_BUFFERED_IO;
    DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    ConDrvCreateLink(L"\\DosDevices\\CON", L"\\Device\\ConDrv\\Console");
    ConDrvCreateLink(L"\\DosDevices\\CONIN$", L"\\Device\\ConDrv\\CurrentIn");
    ConDrvCreateLink(L"\\DosDevices\\CONOUT$", L"\\Device\\ConDrv\\CurrentOut");
    return STATUS_SUCCESS;
}
