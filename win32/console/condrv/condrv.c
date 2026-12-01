/*++

Copyright (c) 2026  Dr. Chang Liu, PhD.

Module Name:

    condrv.c

Abstract:

    Console device objects and in-process console host integration.

--*/

#include <ntddk.h>
#include <nturtl.h>
#include <stdio.h>
#include <condrv.h>
#include <conhost.h>

#define CONDRV_TAG 'vDdC'
#define CONDRV_INPUT_BUFFER_SIZE 4096
#define CONDRV_DEFAULT_WIDTH 80
#define CONDRV_DEFAULT_HEIGHT 25
#define CONDRV_DEFAULT_ATTR 0x0007
#define CONDRV_DEFAULT_INPUT_MODE 0x0007
#define CONDRV_DEFAULT_OUTPUT_MODE 0x0003
#define CONDRV_ENABLE_WRAP_AT_EOL_OUTPUT 0x0002
#define CONDRV_DEFAULT_CODEPAGE 65001
#define CONDRV_TITLE_SIZE 256

#define CONDRV_KEY_EVENT 0x0001
#define CONDRV_VK_BACK 0x08
#define CONDRV_VK_TAB 0x09
#define CONDRV_VK_RETURN 0x0D
#define CONDRV_VK_ESCAPE 0x1B
#define CONDRV_VK_SPACE 0x20

typedef struct _CONDRV_KEY_EVENT_RECORD {
    ULONG KeyDown;
    WORD RepeatCount;
    WORD VirtualKeyCode;
    WORD VirtualScanCode;
    union {
	WCHAR UnicodeChar;
	CHAR AsciiChar;
    } Character;
    ULONG ControlKeyState;
} CONDRV_KEY_EVENT_RECORD, *PCONDRV_KEY_EVENT_RECORD;

C_ASSERT(FIELD_OFFSET(CONDRV_KEY_EVENT_RECORD, Character) == 0xA);

typedef struct _CONDRV_INPUT_RECORD {
    WORD EventType;
    union {
	CONDRV_KEY_EVENT_RECORD KeyEvent;
    } Event;
} CONDRV_INPUT_RECORD, *PCONDRV_INPUT_RECORD;

C_ASSERT(sizeof(CONDRV_INPUT_RECORD) == 20);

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
    CONDRV_OUTPUT_INFO Info;
};

struct _CONDRV_CLIENT {
    LONG RefCount;
    ULONG Id;
    PCONDRV_CONSOLE Console;
    LIST_ENTRY Entry;
};

typedef enum _CONDRV_READ_MODE {
    ConDrvReadModeBytes,
    ConDrvReadModeUnicode,
    ConDrvReadModeInput,
    ConDrvReadModePeek
} CONDRV_READ_MODE;

typedef struct _CONDRV_WAIT {
    LIST_ENTRY Entry;
    PIRP Irp;
    PFILE_OBJECT FileObject;
    PVOID Buffer;
    ULONG Length;
    CONDRV_READ_MODE Mode;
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
    ULONG InputMode;
    ULONG OutputMode;
    ULONG InputCp;
    ULONG OutputCp;
    ULONG TitleLength;
    WCHAR Title[CONDRV_TITLE_SIZE];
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
    PVOID ConhostImage;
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
static const UNICODE_STRING ConDrvNameScreenBuffer = RTL_CONSTANT_STRING(L"\\ScreenBuffer");
static const UNICODE_STRING ConDrvNameConsole = RTL_CONSTANT_STRING(L"\\Console");
static const UNICODE_STRING ConDrvNameRoot = RTL_CONSTANT_STRING(L"\\");
static const UNICODE_STRING ConDrvNameReference = RTL_CONSTANT_STRING(L"\\Reference");
static const UNICODE_STRING ConDrvNameRelativeReference = RTL_CONSTANT_STRING(L"Reference");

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

static PCONDRV_SCREEN ConDrvActiveScreen(IN PCONDRV_FILE File)
{
    if (File->Screen)
	return File->Screen;
    return File->Console ? File->Console->Active : NULL;
}

static VOID ConDrvConsumeInput(IN OUT PCONDRV_CONSOLE Console, IN ULONG Count)
{
    if (Count >= Console->InputCount) {
	Console->InputHead = 0;
	Console->InputTail = 0;
	Console->InputCount = 0;
	KeClearEvent(&Console->InputEvent);
    } else {
	Console->InputHead = (Console->InputHead + Count) % CONDRV_INPUT_BUFFER_SIZE;
	Console->InputCount -= Count;
    }
}

static ULONG ConDrvCopyInputBytes(IN OUT PCONDRV_CONSOLE Console, OUT PVOID Buffer,
				  IN ULONG Length, IN BOOLEAN Remove)
{
    PUCHAR Bytes = Buffer;
    ULONG Count = min(Length, Console->InputCount);
    ULONG Index;

    for (Index = 0; Index < Count; Index++) {
	ULONG Position = (Console->InputHead + Index) % CONDRV_INPUT_BUFFER_SIZE;
	Bytes[Index] = Console->InputBuffer[Position];
    }
    if (Remove)
	ConDrvConsumeInput(Console, Count);
    return Count;
}

static WORD ConDrvVirtualKey(IN UCHAR Character)
{
    if (Character >= 'a' && Character <= 'z')
	return Character - 'a' + 'A';
    if (Character >= 'A' && Character <= 'Z')
	return Character;
    if (Character >= '0' && Character <= '9')
	return Character;
    switch (Character) {
    case '\r':
	return CONDRV_VK_RETURN;
    case '\b':
	return CONDRV_VK_BACK;
    case '\t':
	return CONDRV_VK_TAB;
    case 0x1b:
	return CONDRV_VK_ESCAPE;
    case ' ':
	return CONDRV_VK_SPACE;
    default:
	return 0;
    }
}

static VOID ConDrvMakeInputRecord(IN UCHAR Character, OUT PCONDRV_INPUT_RECORD Record)
{
    RtlZeroMemory(Record, sizeof(*Record));
    Record->EventType = CONDRV_KEY_EVENT;
    Record->Event.KeyEvent.KeyDown = TRUE;
    Record->Event.KeyEvent.RepeatCount = 1;
    Record->Event.KeyEvent.VirtualKeyCode = ConDrvVirtualKey(Character);
    Record->Event.KeyEvent.Character.UnicodeChar = Character;
    Record->Event.KeyEvent.Character.AsciiChar = Character;
}

static ULONG ConDrvCopyInputRecords(IN OUT PCONDRV_CONSOLE Console, OUT PVOID Buffer,
				    IN ULONG Length, IN BOOLEAN Remove)
{
    PCONDRV_INPUT_RECORD Records = Buffer;
    ULONG Count = min(Length / sizeof(*Records), Console->InputCount);
    ULONG Index;

    for (Index = 0; Index < Count; Index++) {
	ULONG Position = (Console->InputHead + Index) % CONDRV_INPUT_BUFFER_SIZE;
	ConDrvMakeInputRecord(Console->InputBuffer[Position], &Records[Index]);
    }
    if (Remove)
	ConDrvConsumeInput(Console, Count);
    return Count * sizeof(*Records);
}

static ULONG ConDrvCopyInputUnicode(IN OUT PCONDRV_CONSOLE Console, OUT PWCHAR Buffer,
				    IN ULONG Length, IN BOOLEAN Remove)
{
    ULONG Count = min(Length / sizeof(WCHAR), Console->InputCount);
    ULONG Index;

    for (Index = 0; Index < Count; Index++) {
	ULONG Position = (Console->InputHead + Index) % CONDRV_INPUT_BUFFER_SIZE;
	Buffer[Index] = Console->InputBuffer[Position];
    }
    if (Remove)
	ConDrvConsumeInput(Console, Count);
    return Count * sizeof(WCHAR);
}

static ULONG ConDrvReadInputData(IN OUT PCONDRV_CONSOLE Console, OUT PVOID Buffer,
				 IN ULONG Length, IN CONDRV_READ_MODE Mode)
{
    switch (Mode) {
    case ConDrvReadModeBytes:
	return ConDrvCopyInputBytes(Console, Buffer, Length, TRUE);
    case ConDrvReadModeUnicode:
	return ConDrvCopyInputUnicode(Console, Buffer, Length, TRUE);
    case ConDrvReadModeInput:
	return ConDrvCopyInputRecords(Console, Buffer, Length, TRUE);
    default:
	return ConDrvCopyInputRecords(Console, Buffer, Length, FALSE);
    }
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
    while (!IsListEmpty(&Console->ReadWaiters)) {
	PLIST_ENTRY Entry = Console->ReadWaiters.Flink;
	PCONDRV_WAIT Wait = CONTAINING_RECORD(Entry, CONDRV_WAIT, Entry);
	ULONG Count;

	if (!Console->InputCount)
	    break;
	Count = ConDrvReadInputData(Console, Wait->Buffer, Wait->Length, Wait->Mode);
	if (!Count && Wait->Mode != ConDrvReadModePeek)
	    break;

	RemoveEntryList(Entry);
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
				    OUT PVOID Buffer, IN ULONG Length,
				    IN CONDRV_READ_MODE Mode)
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
    Wait->Mode = Mode;
    InsertTailList(&File->Console->ReadWaiters, &Wait->Entry);
    IoMarkIrpPending(Irp);
    return STATUS_PENDING;
}

static NTSTATUS ConDrvRead(IN OUT PCONDRV_FILE File, IN OUT PIRP Irp, OUT PVOID Buffer,
			   IN ULONG Length, IN CONDRV_READ_MODE Mode)
{
    if (!File->Console)
	return STATUS_INVALID_HANDLE;
    if (!Length)
	return STATUS_SUCCESS;
    ULONG Count = ConDrvReadInputData(File->Console, Buffer, Length, Mode);
    if (Count || (Mode == ConDrvReadModePeek && File->Console->InputCount)) {
	Irp->IoStatus.Information = Count;
	return STATUS_SUCCESS;
    }
    return ConDrvQueueReadWait(File, Irp, Buffer, Length, Mode);
}

static NTAPI VOID ConDrvInjectInput(IN PVOID Host, IN const UCHAR *Buffer,
				    IN ULONG Length)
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
    Screen->Info.Width = CONDRV_DEFAULT_WIDTH;
    Screen->Info.Height = CONDRV_DEFAULT_HEIGHT;
    Screen->Info.MaxWidth = CONDRV_DEFAULT_WIDTH;
    Screen->Info.MaxHeight = CONDRV_DEFAULT_HEIGHT;
    Screen->Info.WinLeft = 0;
    Screen->Info.WinTop = 0;
    Screen->Info.WinRight = CONDRV_DEFAULT_WIDTH - 1;
    Screen->Info.WinBottom = CONDRV_DEFAULT_HEIGHT - 1;
    Screen->Info.CursorSize = 25;
    Screen->Info.CursorVisible = TRUE;
    Screen->Info.Attr = CONDRV_DEFAULT_ATTR;
    Screen->Info.PopupAttr = CONDRV_DEFAULT_ATTR;
    Screen->Info.FontWidth = 8;
    Screen->Info.FontHeight = 16;
    Screen->Info.FontWeight = 400;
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

static VOID ConDrvAdvanceCursor(IN OUT PCONDRV_SCREEN Screen, IN WCHAR Character,
				IN BOOLEAN Wrap)
{
    PCONDRV_OUTPUT_INFO Info = &Screen->Info;

    switch (Character) {
    case L'\r':
	Info->CursorX = 0;
	break;
    case L'\n':
	Info->CursorY = min(Info->CursorY + 1, Info->Height - 1);
	break;
    case L'\b':
	if (Info->CursorX > 0)
	    Info->CursorX--;
	break;
    case L'\t':
	Info->CursorX = (Info->CursorX + 8) & ~7;
	break;
    default:
	Info->CursorX++;
	break;
    }
    if (Info->CursorX >= Info->Width) {
	if (Wrap) {
	    Info->CursorX = 0;
	    Info->CursorY = min(Info->CursorY + 1, Info->Height - 1);
	} else {
	    Info->CursorX = Info->Width - 1;
	}
    }
}

static VOID ConDrvAdvanceBytes(IN OUT PCONDRV_SCREEN Screen, IN PCSTR Text, IN ULONG Length)
{
    BOOLEAN Wrap = !!(Screen->Console &&
		      (Screen->Console->OutputMode & CONDRV_ENABLE_WRAP_AT_EOL_OUTPUT));

    while (Length--) {
	ConDrvAdvanceCursor(Screen, (UCHAR)*Text++, Wrap);
    }
}

static VOID ConDrvAdvanceUnicode(IN OUT PCONDRV_SCREEN Screen, IN PCWSTR Text,
				 IN ULONG Length)
{
    BOOLEAN Wrap = !!(Screen->Console &&
		      (Screen->Console->OutputMode & CONDRV_ENABLE_WRAP_AT_EOL_OUTPUT));

    while (Length--) {
	ConDrvAdvanceCursor(Screen, *Text++, Wrap);
    }
}

static NTSTATUS ConDrvWriteBytes(IN OUT PCONDRV_SCREEN Screen, IN PCSTR Text,
				 IN ULONG Length)
{
    NTSTATUS Status = ConhostOperations.WriteText(Screen ? Screen->Id : 0, Text, Length);
    if (NT_SUCCESS(Status) && Screen)
	ConDrvAdvanceBytes(Screen, Text, Length);
    return Status;
}

static NTSTATUS ConDrvWriteUnicode(IN OUT PCONDRV_SCREEN Screen, IN PCWSTR Text,
				   IN ULONG Length)
{
    ULONG Utf8Length = 0;
    ULONG Utf8Written = 0;
    PCHAR Utf8 = NULL;
    NTSTATUS Status;

    if (!Length)
	return STATUS_SUCCESS;
    Status = RtlUnicodeToUTF8N(NULL, 0, &Utf8Length, Text, Length);
    if (!NT_SUCCESS(Status) && Status != STATUS_BUFFER_TOO_SMALL)
	return Status;
    if (!Utf8Length)
	return STATUS_SUCCESS;

    Utf8 = ExAllocatePoolWithTag(NonPagedPool, Utf8Length + sizeof(CHAR), CONDRV_TAG);
    if (!Utf8)
	return STATUS_NO_MEMORY;
    Status = RtlUnicodeToUTF8N(Utf8, Utf8Length, &Utf8Written, Text, Length);
    if (!NT_SUCCESS(Status)) {
	ExFreePoolWithTag(Utf8, CONDRV_TAG);
	return Status;
    }
    Utf8[Utf8Written] = '\0';
    Status = ConhostOperations.WriteText(Screen ? Screen->Id : 0, Utf8, Utf8Written);
    if (NT_SUCCESS(Status) && Screen)
	ConDrvAdvanceUnicode(Screen, Text, Length / sizeof(WCHAR));
    ExFreePoolWithTag(Utf8, CONDRV_TAG);
    return Status;
}

static VOID ConDrvSetOutputInfo(IN OUT PCONDRV_SCREEN Screen,
				IN PCONDRV_OUTPUT_INFO_PARAMS Params)
{
    PCONDRV_OUTPUT_INFO Info = &Screen->Info;
    ULONG Mask = Params->Mask;

    if (Mask & SET_CONSOLE_OUTPUT_INFO_CURSOR_GEOM) {
	Info->CursorSize = Params->Info.CursorSize;
	Info->CursorVisible = Params->Info.CursorVisible;
    }
    if (Mask & SET_CONSOLE_OUTPUT_INFO_CURSOR_POS) {
	Info->CursorX = min(max(Params->Info.CursorX, 0), Info->Width - 1);
	Info->CursorY = min(max(Params->Info.CursorY, 0), Info->Height - 1);
    }
    if (Mask & SET_CONSOLE_OUTPUT_INFO_SIZE) {
	Info->Width = max(Params->Info.Width, 1);
	Info->Height = max(Params->Info.Height, 1);
	Info->WinRight = min(Info->WinRight, Info->Width - 1);
	Info->WinBottom = min(Info->WinBottom, Info->Height - 1);
	Info->CursorX = min(Info->CursorX, Info->Width - 1);
	Info->CursorY = min(Info->CursorY, Info->Height - 1);
    }
    if (Mask & SET_CONSOLE_OUTPUT_INFO_ATTR)
	Info->Attr = Params->Info.Attr;
    if (Mask & SET_CONSOLE_OUTPUT_INFO_DISPLAY_WINDOW) {
	Info->WinLeft = Params->Info.WinLeft;
	Info->WinTop = Params->Info.WinTop;
	Info->WinRight = Params->Info.WinRight;
	Info->WinBottom = Params->Info.WinBottom;
    }
    if (Mask & SET_CONSOLE_OUTPUT_INFO_MAX_SIZE) {
	Info->MaxWidth = Params->Info.MaxWidth;
	Info->MaxHeight = Params->Info.MaxHeight;
    }
    if (Mask & SET_CONSOLE_OUTPUT_INFO_POPUP_ATTR)
	Info->PopupAttr = Params->Info.PopupAttr;
    if (Mask & SET_CONSOLE_OUTPUT_INFO_FONT) {
	Info->FontWidth = Params->Info.FontWidth;
	Info->FontHeight = Params->Info.FontHeight;
	Info->FontWeight = Params->Info.FontWeight;
	Info->FontPitchFamily = Params->Info.FontPitchFamily;
    }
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
    Console->InputMode = CONDRV_DEFAULT_INPUT_MODE;
    Console->OutputMode = CONDRV_DEFAULT_OUTPUT_MODE;
    Console->InputCp = CONDRV_DEFAULT_CODEPAGE;
    Console->OutputCp = CONDRV_DEFAULT_CODEPAGE;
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

static PCONDRV_CLIENT ConDrvCreateClient(IN OUT PCONDRV_CONSOLE Console)
{
    PCONDRV_CLIENT Client;

    Client = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Client), CONDRV_TAG);
    if (!Client)
	return NULL;
    RtlZeroMemory(Client, sizeof(*Client));
    Client->RefCount = 1;
    Client->Id = ++ConDrvHost.NextClientId;
    Client->Console = Console;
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

static NTSTATUS ConDrvConsoleIoctl(IN OUT PCONDRV_FILE File, IN OUT PIRP Irp,
				   IN PIO_STACK_LOCATION Stack)
{
    ULONG Code = Stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG InputLength = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG OutputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID Buffer = Irp->SystemBuffer;
    PCONDRV_CONSOLE Console = File->Console;
    PCONDRV_SCREEN Screen;
    NTSTATUS Status;

    switch (Code) {
    case IOCTL_CONDRV_GET_MODE:
	if (!Console)
	    return STATUS_INVALID_HANDLE;
	if (OutputLength < sizeof(ULONG))
	    return STATUS_BUFFER_TOO_SMALL;
	if (File->Type == ConDrvFileInput || File->Type == ConDrvFileConsole)
	    *(PULONG)Buffer = Console->InputMode;
	else
	    *(PULONG)Buffer = Console->OutputMode;
	Irp->IoStatus.Information = sizeof(ULONG);
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_SET_MODE:
	if (!Console)
	    return STATUS_INVALID_HANDLE;
	if (InputLength < sizeof(ULONG))
	    return STATUS_INVALID_PARAMETER;
	if (File->Type == ConDrvFileInput || File->Type == ConDrvFileConsole)
	    Console->InputMode = *(PULONG)Buffer;
	else
	    Console->OutputMode = *(PULONG)Buffer;
	Irp->IoStatus.Information = InputLength;
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_GET_INPUT_INFO: {
	PCONDRV_INPUT_INFO Info = Buffer;

	if (!Console)
	    return STATUS_INVALID_HANDLE;
	if (OutputLength < sizeof(*Info))
	    return STATUS_BUFFER_TOO_SMALL;
	Info->InputCp = Console->InputCp;
	Info->OutputCp = Console->OutputCp;
	Irp->IoStatus.Information = sizeof(*Info);
	return STATUS_SUCCESS;
    }

    case IOCTL_CONDRV_SET_INPUT_INFO: {
	PCONDRV_INPUT_INFO_PARAMS Params = Buffer;

	if (!Console)
	    return STATUS_INVALID_HANDLE;
	if (InputLength < sizeof(*Params))
	    return STATUS_INVALID_PARAMETER;
	if (Params->Mask & SET_CONSOLE_INPUT_INFO_INPUT_CODEPAGE)
	    Console->InputCp = Params->Info.InputCp;
	if (Params->Mask & SET_CONSOLE_INPUT_INFO_OUTPUT_CODEPAGE)
	    Console->OutputCp = Params->Info.OutputCp;
	Irp->IoStatus.Information = InputLength;
	return STATUS_SUCCESS;
    }

    case IOCTL_CONDRV_GET_OUTPUT_INFO:
	Screen = ConDrvActiveScreen(File);
	if (!Screen)
	    return STATUS_INVALID_HANDLE;
	if (OutputLength < sizeof(Screen->Info))
	    return STATUS_BUFFER_TOO_SMALL;
	RtlCopyMemory(Buffer, &Screen->Info, sizeof(Screen->Info));
	Irp->IoStatus.Information = sizeof(Screen->Info);
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_SET_OUTPUT_INFO:
	Screen = ConDrvActiveScreen(File);
	if (!Screen)
	    return STATUS_INVALID_HANDLE;
	if (InputLength < sizeof(CONDRV_OUTPUT_INFO_PARAMS))
	    return STATUS_INVALID_PARAMETER;
	ConDrvSetOutputInfo(Screen, Buffer);
	Irp->IoStatus.Information = InputLength;
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_GET_INPUT_COUNT:
	if (!Console)
	    return STATUS_INVALID_HANDLE;
	if (OutputLength < sizeof(ULONG))
	    return STATUS_BUFFER_TOO_SMALL;
	*(PULONG)Buffer = Console->InputCount;
	Irp->IoStatus.Information = sizeof(ULONG);
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_READ_INPUT:
	return ConDrvRead(File, Irp, Buffer, OutputLength, ConDrvReadModeInput);

    case IOCTL_CONDRV_READ_CONSOLE:
	return ConDrvRead(File, Irp, Buffer, OutputLength, ConDrvReadModeUnicode);

    case IOCTL_CONDRV_READ_FILE:
	return ConDrvRead(File, Irp, Buffer, OutputLength, ConDrvReadModeBytes);

    case IOCTL_CONDRV_PEEK:
	return ConDrvRead(File, Irp, Buffer, OutputLength, ConDrvReadModePeek);

    case IOCTL_CONDRV_WRITE_INPUT: {
	PCONDRV_INPUT_RECORD Records = Buffer;
	ULONG RecordCount;
	ULONG Index;

	if (!Console)
	    return STATUS_INVALID_HANDLE;
	if (InputLength % sizeof(*Records))
	    return STATUS_INVALID_PARAMETER;
	RecordCount = InputLength / sizeof(*Records);
	for (Index = 0; Index < RecordCount; Index++) {
	    if (Records[Index].EventType != CONDRV_KEY_EVENT ||
		!Records[Index].Event.KeyEvent.KeyDown)
		continue;
	    UCHAR Character =
		(UCHAR)Records[Index].Event.KeyEvent.Character.UnicodeChar;
	    ConDrvWriteInputBuffer(Console, &Character, sizeof(Character));
	}
	ConDrvDrainWaiters(Console);
	Irp->IoStatus.Information = InputLength;
	return STATUS_SUCCESS;
    }

    case IOCTL_CONDRV_WRITE_CONSOLE:
	Screen = ConDrvActiveScreen(File);
	Status = ConDrvWriteUnicode(Screen, Buffer, InputLength);
	if (NT_SUCCESS(Status))
	    Irp->IoStatus.Information = InputLength;
	return Status;

    case IOCTL_CONDRV_WRITE_FILE:
	Screen = ConDrvActiveScreen(File);
	Status = ConDrvWriteBytes(Screen, Buffer, InputLength);
	if (NT_SUCCESS(Status))
	    Irp->IoStatus.Information = InputLength;
	return Status;

    case IOCTL_CONDRV_WRITE_OUTPUT: {
	PCONDRV_OUTPUT_PARAMS Params = Buffer;
	PUCHAR Data;
	ULONG DataLength;
	ULONG Count = 0;

	Screen = ConDrvActiveScreen(File);
	if (!Screen)
	    return STATUS_INVALID_HANDLE;
	if (InputLength < sizeof(*Params))
	    return STATUS_INVALID_PARAMETER;
	Data = (PUCHAR)(Params + 1);
	DataLength = InputLength - sizeof(*Params);
	if (Params->Mode == CHAR_INFO_MODE_TEXT) {
	    Count = DataLength / sizeof(WCHAR);
	    if (Params->X < Screen->Info.Width && Params->Y < Screen->Info.Height) {
		Screen->Info.CursorX = Params->X;
		Screen->Info.CursorY = Params->Y;
	    }
	    Status = ConDrvWriteUnicode(Screen, (PWCHAR)Data, DataLength);
	    if (!NT_SUCCESS(Status))
		return Status;
	} else if (Params->Mode == CHAR_INFO_MODE_ATTR) {
	    Count = DataLength / sizeof(USHORT);
	    if (Count)
		Screen->Info.Attr = *(USHORT *)Data;
	} else {
	    Count = Params->Width ?
			(DataLength / sizeof(CONDRV_CHAR_INFO)) : 0;
	}
	if (OutputLength >= sizeof(CONDRV_SMALL_RECT)) {
	    CONDRV_SMALL_RECT Region = {
		.Left = Params->X,
		.Top = Params->Y,
		.Right = Params->X + Params->Width - 1,
		.Bottom = Params->Y + (Params->Width ? Count / Params->Width : 0) - 1
	    };
	    RtlCopyMemory(Buffer, &Region, sizeof(Region));
	    Irp->IoStatus.Information = sizeof(Region);
	} else if (OutputLength >= sizeof(ULONG)) {
	    *(PULONG)Buffer = Count;
	    Irp->IoStatus.Information = sizeof(ULONG);
	}
	return STATUS_SUCCESS;
    }

    case IOCTL_CONDRV_FILL_OUTPUT: {
	PCONDRV_FILL_OUTPUT_PARAMS Params = Buffer;
	ULONG Count;

	Screen = ConDrvActiveScreen(File);
	if (!Screen)
	    return STATUS_INVALID_HANDLE;
	if (InputLength < sizeof(*Params))
	    return STATUS_INVALID_PARAMETER;
	Count = Params->Count;
	if (OutputLength >= sizeof(ULONG)) {
	    *(PULONG)Buffer = Count;
	    Irp->IoStatus.Information = sizeof(ULONG);
	}
	return STATUS_SUCCESS;
    }

    case IOCTL_CONDRV_SCROLL:
	if (!ConDrvActiveScreen(File))
	    return STATUS_INVALID_HANDLE;
	if (InputLength < sizeof(CONDRV_SCROLL_PARAMS))
	    return STATUS_INVALID_PARAMETER;
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_GET_TITLE: {
	PCONDRV_TITLE_PARAMS Params = Buffer;
	ULONG Length = Console ? Console->TitleLength : 0;

	if (OutputLength < sizeof(*Params) || OutputLength < sizeof(*Params) + Length)
	    return STATUS_BUFFER_TOO_SMALL;
	Params->TitleLen = Length;
	if (Length)
	    RtlCopyMemory(Params->Buffer, Console->Title, Length);
	if (sizeof(*Params) + Length + sizeof(WCHAR) <= OutputLength)
	    Params->Buffer[Length / sizeof(WCHAR)] = UNICODE_NULL;
	Irp->IoStatus.Information = sizeof(*Params) + Length;
	return STATUS_SUCCESS;
    }

    case IOCTL_CONDRV_SET_TITLE:
	if (!Console)
	    return STATUS_INVALID_HANDLE;
	Console->TitleLength = min(InputLength,
				   (CONDRV_TITLE_SIZE - 1) * sizeof(WCHAR));
	Console->TitleLength &= ~(sizeof(WCHAR) - 1);
	if (Console->TitleLength)
	    RtlCopyMemory(Console->Title, Buffer, Console->TitleLength);
	Console->Title[Console->TitleLength / sizeof(WCHAR)] = UNICODE_NULL;
	Irp->IoStatus.Information = InputLength;
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_GET_WINDOW:
	if (OutputLength < sizeof(CONDRV_HANDLE))
	    return STATUS_BUFFER_TOO_SMALL;
	*(CONDRV_HANDLE *)Buffer = 0;
	Irp->IoStatus.Information = sizeof(CONDRV_HANDLE);
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_GET_MOUSE_BUTTONS:
	if (OutputLength < sizeof(ULONG))
	    return STATUS_BUFFER_TOO_SMALL;
	*(PULONG)Buffer = 3;
	Irp->IoStatus.Information = sizeof(ULONG);
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_CTRL_EVENT:
    case IOCTL_CONDRV_BEEP:
    case IOCTL_CONDRV_GET_PROCESS_LIST:
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_FLUSH:
	if (Console) {
	    Console->InputHead = 0;
	    Console->InputTail = 0;
	    Console->InputCount = 0;
	    KeClearEvent(&Console->InputEvent);
	}
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_SETUP_INPUT:
	return STATUS_SUCCESS;

    case IOCTL_CONDRV_ACTIVATE:
	if (File->Screen && File->Console) {
	    ConDrvSetActive(File->Console, File->Screen);
	    return STATUS_SUCCESS;
	}
	return STATUS_INVALID_HANDLE;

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
	    Client = ConDrvCreateClient(Console);
	    if (!Client) {
		Status = STATUS_NO_MEMORY;
		goto out;
	    }
	    File->Type = ConDrvFileConnection;
	    File->Client = Client;
	} else if (ConDrvNameIs(Name, &ConDrvNameInput) ||
		   ConDrvNameIs(Name, &ConDrvNameCurrentIn) ||
		   ConDrvNameIs(Name, &ConDrvNameConsole) ||
		   ConDrvNameIs(Name, &ConDrvNameReference) ||
		   ConDrvNameIs(Name, &ConDrvNameRoot) || !Name->Length) {
	    Console = ConDrvGetDefaultConsole();
	    if (!Console) {
		Status = STATUS_NO_MEMORY;
		goto out;
	    }
	    Client = ConDrvCreateClient(Console);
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
	    Client = ConDrvCreateClient(Console);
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

    if (Related->Type == ConDrvFileServer &&
	ConDrvNameIs(Name, &ConDrvNameRelativeReference)) {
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
	Client = ConDrvCreateClient(Related->Console);
	if (!Client) {
	    Status = STATUS_NO_MEMORY;
	    goto out;
	}
	File->Type = ConDrvFileConnection;
	File->Client = Client;
    } else if (Related->Type == ConDrvFileConnection &&
	       ConDrvNameIs(Name, &ConDrvNameRelativeReference)) {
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
	       ConDrvNameIs(Name, &ConDrvNameRelativeReference)) {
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
    Status = ConDrvRead(File, Irp, Irp->SystemBuffer, Stack->Parameters.Read.Length,
			ConDrvReadModeBytes);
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
    Status = ConDrvWriteBytes(Screen, Irp->SystemBuffer, Length);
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
    if (File->Type == ConDrvFileConnection)
	return ConDrvCompleteDispatch(Irp, STATUS_NOT_SUPPORTED);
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

static NTAPI VOID ConDrvInputWorkItem(IN PDEVICE_OBJECT DeviceObject,
				      IN OPTIONAL PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    ConhostOperations.InputLoop();
}

static NTSTATUS ConDrvQueryServiceString(IN PUNICODE_STRING RegistryPath,
					 IN PCWSTR ValueNameString,
					 OUT PWSTR *pValue)
{
    UNICODE_STRING ParametersName;
    UNICODE_STRING ValueName;
    OBJECT_ATTRIBUTES ObjectAttributes;
    HANDLE ServiceKey = NULL;
    HANDLE ParametersKey = NULL;
    PKEY_VALUE_PARTIAL_INFORMATION ValueInfo = NULL;
    ULONG ResultLength = 0;
    ULONG CharacterCount;
    SIZE_T Length;
    PWSTR Value;
    NTSTATUS Status;

    *pValue = NULL;
    RtlInitUnicodeString(&ParametersName, L"Parameters");
    RtlInitUnicodeString(&ValueName, ValueNameString);

    InitializeObjectAttributes(&ObjectAttributes, RegistryPath,
			       OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    Status = NtOpenKey(&ServiceKey, KEY_READ, &ObjectAttributes);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    InitializeObjectAttributes(&ObjectAttributes, &ParametersName,
			       OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, ServiceKey,
			       NULL);
    Status = NtOpenKey(&ParametersKey, KEY_READ, &ObjectAttributes);
    NtClose(ServiceKey);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    Status = NtQueryValueKey(ParametersKey, &ValueName, KeyValuePartialInformation,
			     NULL, 0, &ResultLength);
    if (Status != STATUS_BUFFER_TOO_SMALL && Status != STATUS_BUFFER_OVERFLOW) {
	goto out;
    }

    ValueInfo = ExAllocatePoolWithTag(NonPagedPool, ResultLength, CONDRV_TAG);
    if (!ValueInfo) {
	Status = STATUS_INSUFFICIENT_RESOURCES;
	goto out;
    }

    Status = NtQueryValueKey(ParametersKey, &ValueName, KeyValuePartialInformation,
			     ValueInfo, ResultLength, &ResultLength);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    if (ValueInfo->Type != REG_SZ) {
	Status = STATUS_OBJECT_TYPE_MISMATCH;
	goto out;
    }
    if (ValueInfo->DataLength < sizeof(WCHAR) ||
	ValueInfo->DataLength % sizeof(WCHAR)) {
	Status = STATUS_OBJECT_NAME_NOT_FOUND;
	goto out;
    }

    CharacterCount = ValueInfo->DataLength / sizeof(WCHAR);
    Length = wcsnlen((PWSTR)ValueInfo->Data, CharacterCount);
    if (!Length || Length >= UNICODE_STRING_MAX_CHARS) {
	Status = STATUS_OBJECT_NAME_NOT_FOUND;
	goto out;
    }

    Value = ExAllocatePoolWithTag(NonPagedPool, (Length + 1) * sizeof(WCHAR),
				  CONDRV_TAG);
    if (!Value) {
	Status = STATUS_INSUFFICIENT_RESOURCES;
	goto out;
    }
    RtlCopyMemory(Value, ValueInfo->Data, Length * sizeof(WCHAR));
    Value[Length] = UNICODE_NULL;
    *pValue = Value;
    Status = STATUS_SUCCESS;

out:
    if (ValueInfo) {
	ExFreePoolWithTag(ValueInfo, CONDRV_TAG);
    }
    NtClose(ParametersKey);
    return Status;
}

static NTSTATUS ConDrvLoadConhost(IN PUNICODE_STRING RegistryPath)
{
    PWSTR ConhostDllPath = NULL;
    UNICODE_STRING ImageName;
    ANSI_STRING ProcedureName;
    PCONHOST_INITIALIZE Initialize;
    PVOID Image = NULL;
    NTSTATUS Status;

    RtlZeroMemory(&ConhostOperations, sizeof(ConhostOperations));
    ConhostOperations.InjectInput = ConDrvInjectInput;
    Status = ConDrvQueryServiceString(RegistryPath, L"ConhostDllPath", &ConhostDllPath);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }
    RtlInitUnicodeString(&ImageName, ConhostDllPath);
    Status = LdrLoadDll(NULL, NULL, &ImageName, &Image);
    ExFreePoolWithTag(ConhostDllPath, CONDRV_TAG);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    RtlInitAnsiString(&ProcedureName, "ConhostInitialize");
    Status = LdrGetProcedureAddress(Image, &ProcedureName, 0, (PVOID *)&Initialize);
    if (!NT_SUCCESS(Status))
	goto fail;
    Status = Initialize(&ConhostOperations, &ConDrvHost);
    if (!NT_SUCCESS(Status))
	goto fail;
    if (!ConhostOperations.InputLoop || !ConhostOperations.WriteText ||
	!ConhostOperations.Shutdown) {
	Status = STATUS_INVALID_IMAGE_FORMAT;
	goto fail;
    }

    ConDrvHost.ConhostImage = Image;
    return STATUS_SUCCESS;

fail:
    LdrUnloadDll(Image);
    RtlZeroMemory(&ConhostOperations, sizeof(ConhostOperations));
    return Status;
}

NTAPI NTSTATUS DriverEntry(IN PDRIVER_OBJECT DriverObject,
			   IN PUNICODE_STRING RegistryPath)
{
    WCHAR DeviceNameBuffer[64];
    UNICODE_STRING DeviceName;
    PDEVICE_OBJECT DeviceObject;
    NTSTATUS Status;
    ULONG Index;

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

    swprintf(DeviceNameBuffer, L"\\Device\\ConDrv%lu", DriverObject->DriverInstanceId);
    DeviceNameBuffer[ARRAYSIZE(DeviceNameBuffer) - 1] = UNICODE_NULL;
    RtlInitUnicodeString(&DeviceName, DeviceNameBuffer);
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

    Status = ConDrvLoadConhost(RegistryPath);
    if (!NT_SUCCESS(Status))
	return Status;
    ConDrvHost.InputWorkItem = IoAllocateWorkItem(DeviceObject);
    if (!ConDrvHost.InputWorkItem)
	return STATUS_NO_MEMORY;
    IoQueueWorkItem(ConDrvHost.InputWorkItem, ConDrvInputWorkItem, DelayedWorkQueue,
		    NULL);
    return STATUS_SUCCESS;
}
