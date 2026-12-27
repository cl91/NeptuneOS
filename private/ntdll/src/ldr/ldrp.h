#pragma once

/* Comment this out to enable debug tracing on debug build */
#ifndef NDEBUG
#define NDEBUG
#endif

#include <ntdll.h>

#define LDRP_HASH_TABLE_ENTRIES 32
#define LDRP_GET_HASH_ENTRY(x) (RtlpHashString((x)) & (LDRP_HASH_TABLE_ENTRIES - 1))
extern LIST_ENTRY LdrpHashTable[LDRP_HASH_TABLE_ENTRIES];
extern BOOLEAN LdrpInLdrInit;
extern BOOLEAN LdrpDriverProcess;
extern BOOLEAN LdrpShutdownInProgress;
extern PVOID LdrpHeap;
extern RTL_CRITICAL_SECTION LdrpLoaderLock;
extern PLDR_DATA_TABLE_ENTRY LdrpImageEntry;
extern UNICODE_STRING LdrpDefaultPath;

static inline NTSTATUS LdrpUtf8ToUnicodeString(IN PCSTR String,
					       OUT PUNICODE_STRING UnicodeString)
{
    return RtlpUtf8ToUnicodeString(LdrpHeap, String, UnicodeString);
}

static inline VOID LdrpFreeUnicodeString(IN UNICODE_STRING String)
{
    return RtlpFreeUnicodeString(LdrpHeap, String);
}

static inline NTSTATUS LdrpUnicodeStringToUtf8String(IN PCUNICODE_STRING String,
						     OUT PCHAR *Utf8String)
{
    return RtlpUnicodeStringToUtf8String(LdrpHeap, String, Utf8String);
}

/* Scan the FullDllName and find the base file name. */
static inline VOID LdrpSetBaseDllName(IN PUNICODE_STRING FullDllName,
				      OUT PUNICODE_STRING BaseDllName)
{
    ULONG BaseNameStart = 0;
    for (LONG i = FullDllName->Length / sizeof(WCHAR); i > 0; i--) {
	if (FullDllName->Buffer[i-1] == '\\') {
	    BaseNameStart = i;
	    break;
	}
    }
    BaseDllName->Buffer = &FullDllName->Buffer[BaseNameStart];
    BaseDllName->Length = FullDllName->Length - BaseNameStart * sizeof(WCHAR);
    BaseDllName->MaximumLength = BaseDllName->Length;
}

/* nlsdata.c */
extern NLS_FILE_HEADER LdrpUtf8NlsData;
extern UCHAR LdrpUnicodeCaseTableData[];

/* dll.c */
VOID LdrpInsertMemoryTableEntry(IN PLDR_DATA_TABLE_ENTRY LdrEntry,
				IN OPTIONAL PCSTR BaseDllName);
PLDR_DATA_TABLE_ENTRY LdrpAllocateDataTableEntry(IN PVOID BaseAddress);
BOOLEAN LdrpCheckForLoadedDll(IN PCSTR DllName,
			      OUT OPTIONAL PLDR_DATA_TABLE_ENTRY *LdrEntry);
BOOLEAN LdrpCheckForLoadedDllHandle(IN PVOID Base,
				    OUT PLDR_DATA_TABLE_ENTRY *LdrEntry);
NTSTATUS LdrpLoadImportModule(IN OPTIONAL PCWSTR DllPath,
			      IN PCSTR ImportName,
			      OUT PLDR_DATA_TABLE_ENTRY *DataTableEntry,
			      OUT OPTIONAL PBOOLEAN Existing);
NTSTATUS LdrpLoadDll(IN OPTIONAL PCWSTR DllPath,
		     IN PCSTR DllName,
		     OUT PVOID *BaseAddress);

/* pe.c */
ULONG LdrpRelocateImage(IN PVOID BaseAddress,
			IN PCCH  LoaderName,
			IN ULONG Success,
			IN ULONG Conflict,
			IN ULONG Invalid);
ULONG LdrpRelocateImageWithBias(IN PVOID BaseAddress,
				IN LONGLONG AdditionalBias,
				IN PCCH  LoaderName,
				IN ULONG Success,
				IN ULONG Conflict,
				IN ULONG Invalid);
NTSTATUS LdrpWalkImportDescriptor(IN OPTIONAL PCWSTR DllPath,
				  IN PLDR_DATA_TABLE_ENTRY LdrEntry);
PVOID LdrpFetchAddressOfEntryPoint(IN PVOID ImageBase);

/* ../rtl/actctx.c */
NTSTATUS RtlpInitializeActCtx(VOID);

/* ../rtl/condvar.c */
VOID RtlpInitializeKeyedEvent(VOID);

/* ../rtl/critical.c */
NTSTATUS LdrpInitCriticalSectionLock(HANDLE CriticalSectionLockSemaphore);

NTSTATUS RtlpInitializeCriticalSection(IN PRTL_CRITICAL_SECTION CriticalSection,
				       IN HANDLE LockSemaphore,
				       IN ULONG SpinCount,
				       IN ULONG Flags);

/* ../rtl/fiber.c */
VOID RtlpRundownFls(IN PRTL_FLS_DATA FlsData);

/* ../rtl/heap.c */
NTSTATUS LdrpInitializeHeapManager(IN PNTDLL_PROCESS_INIT_INFO InitInfo,
				   IN ULONG ProcessHeapFlags,
				   IN PRTL_HEAP_PARAMETERS ProcessHeapParams);

/* ../rtl/locale.c */
NTSTATUS RtlpInitializeLocaleTable(VOID);

/* ../rtl/threadpool.c */
VOID RtlpInitializeThreadPooling(VOID);

/* ../rtl/vectoreh.c */
VOID RtlpInitializeVectoredExceptionHandling(IN PNTDLL_PROCESS_INIT_INFO InitInfo);
