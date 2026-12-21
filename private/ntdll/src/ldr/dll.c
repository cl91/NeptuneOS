#include "ldrp.h"
#include <printf.h>

#define LDR_DLL_DEFAULT_EXTENSION	".dll"
#define LDR_DRIVER_DLL_EXTENSION	".sys"
C_ASSERT(sizeof(LDR_DRIVER_DLL_EXTENSION) == sizeof(LDR_DLL_DEFAULT_EXTENSION));

PLDR_DATA_TABLE_ENTRY LdrpAllocateDataTableEntry(IN PVOID BaseAddress)
{
    /* Make sure the header is valid */
    PIMAGE_NT_HEADERS NtHeader = RtlImageNtHeader(BaseAddress);
    DPRINT("LdrpAllocateDataTableEntry(%p), NtHeader %p\n", BaseAddress,
	   NtHeader);
    if (!NtHeader) {
	return NULL;
    }

    PLDR_DATA_TABLE_ENTRY LdrEntry = RtlAllocateHeap(LdrpHeap,
						     HEAP_ZERO_MEMORY,
						     sizeof(LDR_DATA_TABLE_ENTRY));
    if (!LdrEntry) {
	return NULL;
    }

    LdrEntry->DllBase = BaseAddress;
    LdrEntry->SizeOfImage = NtHeader->OptionalHeader.SizeOfImage;
    LdrEntry->TimeDateStamp = NtHeader->FileHeader.TimeDateStamp;
    LdrEntry->PatchInformation = NULL;
    return LdrEntry;
}

VOID LdrpInsertMemoryTableEntry(IN PLDR_DATA_TABLE_ENTRY LdrEntry,
				IN OPTIONAL PCSTR BaseDllName)
{
    PPEB_LDR_DATA PebData = NtCurrentPeb()->LdrData;

    if (BaseDllName) {
	ULONG i = LDRP_GET_HASH_ENTRY(BaseDllName);
	InsertTailList(&LdrpHashTable[i], &LdrEntry->HashLinks);
    }

    InsertTailList(&PebData->InLoadOrderModuleList, &LdrEntry->InLoadOrderLinks);

    PLDR_DATA_TABLE_ENTRY NextEntry = NULL;
    LoopOverList(Entry, &PebData->InMemoryOrderModuleList,
		 LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks) {
	if ((ULONG_PTR)Entry->DllBase > (ULONG_PTR)LdrEntry->DllBase) {
	    NextEntry = Entry;
	    break;
	}
    }
    if (NextEntry) {
	InsertTailList(&NextEntry->InMemoryOrderLinks, &LdrEntry->InMemoryOrderLinks);
    } else {
	InsertTailList(&PebData->InMemoryOrderModuleList, &LdrEntry->InMemoryOrderLinks);
    }

#if DBG
    /* Make sure the InMemoryOrderModuleList is actually ordered. */
    ULONG_PTR BaseAddress = 0;
    LoopOverList(Entry, &PebData->InMemoryOrderModuleList,
		 LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks) {
	assert(BaseAddress < (ULONG_PTR)Entry->DllBase);
	BaseAddress = (ULONG_PTR)Entry->DllBase;
    }
#endif
}

VOID LdrpFreeDataTableEntry(IN PLDR_DATA_TABLE_ENTRY Entry)
{
    RtlFreeHeap(LdrpHeap, 0, Entry);
}

BOOLEAN LdrpCheckForLoadedDll(IN PCSTR DllName,
			      OUT OPTIONAL PLDR_DATA_TABLE_ENTRY *LdrEntry)
{
    if (!DllName) {
	return FALSE;
    }

    /* Get hash index */
    ULONG HashIndex = LDRP_GET_HASH_ENTRY(DllName);
    UNICODE_STRING BaseDllName;
    RET_ERR(LdrpUtf8ToUnicodeString(DllName, &BaseDllName));

    /* Traverse that list */
    PLIST_ENTRY ListHead = &LdrpHashTable[HashIndex];
    PLIST_ENTRY ListEntry = ListHead->Flink;
    while (ListEntry != ListHead) {
	/* Get the current entry */
	PLDR_DATA_TABLE_ENTRY CurEntry = CONTAINING_RECORD(ListEntry,
							   LDR_DATA_TABLE_ENTRY,
							   HashLinks);

	/* Check base name of that module */
	if (RtlEqualUnicodeString(&BaseDllName, &CurEntry->BaseDllName, TRUE)) {
	    /* It matches, return it */
	    if (LdrEntry != NULL) {
		*LdrEntry = CurEntry;
	    }
	    DbgTrace("Module '%s' already loaded at %p\n", DllName, CurEntry->DllBase);
	    return TRUE;
	}

	/* Advance to the next entry */
	ListEntry = ListEntry->Flink;
    }

    /* Module was not found, return failure */
    DbgTrace("Module '%s' is not loaded\n", DllName);

    return FALSE;
}

BOOLEAN LdrpCheckForLoadedDllHandle(IN PVOID Base,
				    OUT PLDR_DATA_TABLE_ENTRY *LdrEntry)
{
    static PLDR_DATA_TABLE_ENTRY LdrpLoadedDllHandleCache = NULL;
    PLDR_DATA_TABLE_ENTRY Current;
    PLIST_ENTRY ListHead, Next;

    /* Check the cache first */
    if ((LdrpLoadedDllHandleCache) && (LdrpLoadedDllHandleCache->DllBase == Base)) {
	/* We got lucky, return the cached entry */
	*LdrEntry = LdrpLoadedDllHandleCache;
	return TRUE;
    }

    /* Time for a lookup */
    ListHead = &NtCurrentPeb()->LdrData->InLoadOrderModuleList;
    Next = ListHead->Flink;
    while (Next != ListHead) {
	/* Get the current entry */
	Current = CONTAINING_RECORD(Next, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

	/* Make sure it's not unloading and check for a match */
	if ((Current->InMemoryOrderLinks.Flink) && (Base == Current->DllBase)) {
	    /* Save in cache */
	    LdrpLoadedDllHandleCache = Current;

	    /* Return it */
	    *LdrEntry = Current;
	    return TRUE;
	}

	/* Move to the next one */
	Next = Next->Flink;
    }

    /* Nothing found */
    return FALSE;
}

static NTSTATUS LdrpCreateDllSection(IN OPTIONAL PUNICODE_STRING FullName,
				     IN OPTIONAL HANDLE FileHandle,
				     OUT PHANDLE SectionHandle)
{
    NTSTATUS Status;
    IO_STATUS_BLOCK IoStatusBlock;

    *SectionHandle = NULL;
    /* If the caller did not supply a file handle, open the file first. */
    HANDLE NewFileHandle = NULL;
    if (!FileHandle) {
	if (!FullName) {
	    return STATUS_INVALID_PARAMETER;
	}

	OBJECT_ATTRIBUTES ObjectAttributes;
	InitializeObjectAttributes(&ObjectAttributes, FullName,
				   OBJ_CASE_INSENSITIVE, NULL, NULL);
	Status = NtOpenFile(&NewFileHandle,
			    SYNCHRONIZE | FILE_EXECUTE | FILE_READ_DATA,
			    &ObjectAttributes,
			    &IoStatusBlock,
			    FILE_SHARE_READ | FILE_SHARE_DELETE,
			    FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);

	if (!NT_SUCCESS(Status)) {
	    DPRINT1("LDR: LdrpCreateDllSection - NtOpenFile failed; status = %x\n",
		    Status);
	    return Status == STATUS_OBJECT_NAME_NOT_FOUND ? STATUS_DLL_NOT_FOUND : Status;
	}
	FileHandle = NewFileHandle;
    }

    /* Create a section for the DLL */
    Status = NtCreateSection(SectionHandle,
			     SECTION_MAP_READ | SECTION_MAP_EXECUTE |
			     SECTION_MAP_WRITE | SECTION_QUERY,
			     NULL, NULL, PAGE_EXECUTE, SEC_IMAGE, FileHandle);

    if (!NT_SUCCESS(Status)) {
	*SectionHandle = NULL;
	if (NewFileHandle) {
	    NtClose(NewFileHandle);
	}
	return Status;
    }

    return STATUS_SUCCESS;
}

static NTSTATUS LdrpSetProtection(PVOID ViewBase)
{
    PIMAGE_NT_HEADERS NtHeaders = RtlImageNtHeader(ViewBase);
    if (!NtHeaders) {
	assert(FALSE);
	return STATUS_INVALID_IMAGE_FORMAT;
    }

    /* For all read-only sections with non-zero size, restore the
     * proper protection for the section pages. */
    PIMAGE_SECTION_HEADER Section = IMAGE_FIRST_SECTION(NtHeaders);
    for (ULONG i = 0; i < NtHeaders->FileHeader.NumberOfSections; i++) {
        /* Check for read-only non-zero section */
        if (Section->SizeOfRawData && !(Section->Characteristics & IMAGE_SCN_MEM_WRITE)) {
	    /* Set it to either EXECUTE or READONLY */
	    ULONG Protection = (Section->Characteristics & IMAGE_SCN_MEM_EXECUTE) ?
		PAGE_EXECUTE : PAGE_READONLY;

	    /* Add PAGE_NOCACHE if needed */
	    if (Section->Characteristics & IMAGE_SCN_MEM_NOT_CACHED) {
		Protection |= PAGE_NOCACHE;
	    }

	    PVOID SectionBase = (PVOID)((ULONG_PTR)ViewBase + Section->VirtualAddress);
	    SIZE_T SizeOfRawData = Section->SizeOfRawData;
	    RET_ERR(NtProtectVirtualMemory(NtCurrentProcess(), &SectionBase,
					   &SizeOfRawData, Protection, &Protection));
        }
        Section++;
    }

    return STATUS_SUCCESS;
}

static NTSTATUS LdrpMapDll(IN PCSTR DllName,
			   IN PCSTR DllPath,
			   IN BOOLEAN Static,
			   OUT PLDR_DATA_TABLE_ENTRY *DataTableEntry)
{
    assert(DllName);
    assert(DllPath);
    HANDLE SectionHandle = NULL;
    PVOID ViewBase = NULL;
    PLDR_DATA_TABLE_ENTRY LdrEntry = NULL;
    DPRINT1("LDR: LdrpMapDll: Image Name %s, Full Path %s\n", DllName, DllPath);

    UNICODE_STRING BaseDllName = {};
    UNICODE_STRING FullDllPath = {};
    UNICODE_STRING NtDllPath = {};
    PUNICODE_STRING SectionPath;
    NTSTATUS Status;
    IF_ERR_GOTO(err, Status, LdrpUtf8ToUnicodeString(DllName, &BaseDllName));
    IF_ERR_GOTO(err, Status, LdrpUtf8ToUnicodeString(DllPath, &FullDllPath));

    /* Search results are DOS paths and need conversion. Explicit NT paths can
     * be opened directly. */
    SectionPath = &FullDllPath;
    if ((FullDllPath.Length < (4 * sizeof(WCHAR)) ||
	 (FullDllPath.Buffer[0] != L'\\') || (FullDllPath.Buffer[1] != L'?') ||
	 (FullDllPath.Buffer[2] != L'?') || (FullDllPath.Buffer[3] != L'\\'))) {
	IF_ERR_GOTO(err, Status,
		    RtlDosPathNameToNtPathName_U_WithStatus(FullDllPath.Buffer,
							    &NtDllPath, NULL, NULL));
	SectionPath = &NtDllPath;
    }

    /* Open the dll file and create an image section for it */
    IF_ERR_GOTO(err, Status, LdrpCreateDllSection(SectionPath, NULL,
						   &SectionHandle));
    if (NtDllPath.Buffer) {
	RtlFreeUnicodeString(&NtDllPath);
	NtDllPath = (UNICODE_STRING){};
    }

    /* Map the section view. The server will first try to map the image at its
     * preferred image base, and if that's not possible, it will search for an
     * appropriate space and map the image there. */
    SIZE_T ViewSize = 0;
    Status = NtMapViewOfSection(SectionHandle, NtCurrentProcess(),
				&ViewBase, 0, 0, NULL, &ViewSize,
				ViewShare, 0, PAGE_READWRITE);
    if (!NT_SUCCESS(Status)) {
	goto err;
    }

    /* Get the NT Header */
    PIMAGE_NT_HEADERS NtHeaders = RtlImageNtHeader(ViewBase);
    if (!NtHeaders) {
	/* Invalid image. This should never happen. Assert in debug build. */
	assert(FALSE);
	Status = STATUS_INVALID_IMAGE_FORMAT;
	goto err;
    }

    /* Allocate an entry in the loader database */
    LdrEntry = LdrpAllocateDataTableEntry(ViewBase);
    if (!LdrEntry) {
	Status = STATUS_NO_MEMORY;
	goto err;
    }

    /* Setup the entry */
    LdrEntry->Flags = Static ? LDRP_STATIC_LINK : 0;
    LdrEntry->LoadCount = 0;
    LdrEntry->FullDllName = FullDllPath;
    LdrEntry->BaseDllName = BaseDllName;
    LdrEntry->EntryPoint = LdrpFetchAddressOfEntryPoint(LdrEntry->DllBase);

    DPRINT1("LDR: LdrpMapDll: Full Name %wZ, Base Name %wZ\n",
	    &FullDllPath, &BaseDllName);

    if (NtHeaders->FileHeader.Characteristics & IMAGE_FILE_DLL) {
	LdrEntry->Flags |= LDRP_IMAGE_DLL;
    }

    /* If we're not a DLL, clear the entrypoint */
    if (!(LdrEntry->Flags & LDRP_IMAGE_DLL)) {
	LdrEntry->EntryPoint = 0;
    }

    /* If the image is not mapped at its preferred image base, do the relocation. */
    ULONG_PTR ImageBase = (ULONG_PTR)NtHeaders->OptionalHeader.ImageBase;
    if ((ULONG_PTR)ViewBase != ImageBase) {
	/* In this case the image must not have its relocation information stripped. */
	if (NtHeaders->FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED) {
	    DPRINT("Image relocation stripped. Cannot relocate image\n");
	    Status = STATUS_INVALID_IMAGE_FORMAT;
	    goto err;
	}
#ifdef _M_IX86
	/* This check is only needed on i386 as the .reloc section is usually empty
	 * on AMD64 and ARM64. */
	ULONG RelocDataSize = 0;
	PVOID RelocData = RtlImageDirectoryEntryToData(ViewBase, TRUE,
						       IMAGE_DIRECTORY_ENTRY_BASERELOC,
						       &RelocDataSize);

	if (!RelocData && !RelocDataSize) {
	    DPRINT("Empty image relocation data (%p, size 0x%x). Cannot relocate image\n",
		   RelocData, RelocDataSize);
	    Status = STATUS_INVALID_IMAGE_FORMAT;
	    goto err;
	}
#endif

	DPRINT("LDR: LdrpMapDll Relocating Image Name %s (%p-%p -> %p-%p)\n",
	       DllName, (PVOID)ImageBase, (PVOID)((SIZE_T)ImageBase + ViewSize),
	       ViewBase, (PVOID)((SIZE_T)ViewBase + ViewSize));

	/* Do the relocation. Note for image sections that are not loaded in their
	 * preferred base address, all pages are mapped read-write by default. */
	Status = LdrpRelocateImageWithBias(ViewBase, 0LL, NULL,
					   STATUS_SUCCESS,
					   STATUS_CONFLICTING_ADDRESSES,
					   STATUS_INVALID_IMAGE_FORMAT);
	if (!NT_SUCCESS(Status)) {
	    DPRINT1("LDR: Fixups unsuccessfully applied @ %p\n",
		    ViewBase);
	    goto err;
	}

	DPRINT1("LDR: Fixups successfully applied @ %p\n", ViewBase);
	LdrEntry->Flags |= LDRP_IMAGE_NOT_AT_BASE;
    }

    LdrpInsertMemoryTableEntry(LdrEntry, DllName);
    *DataTableEntry = LdrEntry;
    return STATUS_SUCCESS;

err:
    if (NtDllPath.Buffer) {
	RtlFreeUnicodeString(&NtDllPath);
    }
    if (FullDllPath.Buffer) {
	LdrpFreeUnicodeString(FullDllPath);
    }
    if (BaseDllName.Buffer) {
	LdrpFreeUnicodeString(BaseDllName);
    }
    if (ViewBase) {
    	NtUnmapViewOfSection(NtCurrentProcess(), ViewBase);
    }
    if (SectionHandle) {
	NtClose(SectionHandle);
    }
    if (LdrEntry) {
	LdrpFreeDataTableEntry(LdrEntry);
    }
    return Status;
}

static NTSTATUS LdrpCopyDllNameWithExtension(IN PCUNICODE_STRING DllName,
					     IN PCUNICODE_STRING Extension,
					     OUT PUNICODE_STRING FullDllName)
{
    BOOLEAN GotExtension = FALSE;
    for (LONG i = DllName->Length / sizeof(WCHAR); i > 0; i--) {
	if (DllName->Buffer[i - 1] == L'.') {
	    GotExtension = TRUE;
	    break;
	}
	if (DllName->Buffer[i - 1] == OBJ_NAME_PATH_SEPARATOR) {
	    break;
	}
    }

    USHORT ExtensionLength = GotExtension ? 0 : Extension->Length;
    if (DllName->Length >
	(UNICODE_STRING_MAX_BYTES - ExtensionLength - sizeof(UNICODE_NULL))) {
	return STATUS_NAME_TOO_LONG;
    }
    FullDllName->MaximumLength = DllName->Length + ExtensionLength + sizeof(UNICODE_NULL);
    FullDllName->Buffer = RtlAllocateHeap(LdrpHeap, 0, FullDllName->MaximumLength);
    if (!FullDllName->Buffer) {
	return STATUS_NO_MEMORY;
    }

    RtlCopyMemory(FullDllName->Buffer, DllName->Buffer, DllName->Length);
    if (ExtensionLength) {
	RtlCopyMemory((PCHAR)FullDllName->Buffer + DllName->Length,
		      Extension->Buffer, ExtensionLength);
    }
    FullDllName->Length = DllName->Length + ExtensionLength;
    FullDllName->Buffer[FullDllName->Length / sizeof(WCHAR)] = UNICODE_NULL;
    return STATUS_SUCCESS;
}

static NTSTATUS LdrpGetImportBaseNameUtf8(IN PCSTR ImportName,
					  OUT PCHAR *BaseDllNameA)
{
    UNICODE_STRING ImportNameU = {};
    UNICODE_STRING ImportNameWithExt = {};
    UNICODE_STRING BaseDllName = {};
    UNICODE_STRING ExtensionString;
    NTSTATUS Status;

    IF_ERR_GOTO(done, Status, LdrpUtf8ToUnicodeString(ImportName, &ImportNameU));

    RtlInitUnicodeString(&ExtensionString, LdrpDriverProcess ? L".sys" : L".dll");
    IF_ERR_GOTO(done, Status,
		LdrpCopyDllNameWithExtension(&ImportNameU, &ExtensionString,
					     &ImportNameWithExt));
    LdrpSetBaseDllName(&ImportNameWithExt, &BaseDllName);
    if (!BaseDllName.Length) {
	Status = STATUS_OBJECT_PATH_INVALID;
	goto done;
    }

    IF_ERR_GOTO(done, Status,
		LdrpUnicodeStringToUtf8String(&BaseDllName, BaseDllNameA));

done:
    if (ImportNameWithExt.Buffer) {
	LdrpFreeUnicodeString(ImportNameWithExt);
    }
    if (ImportNameU.Buffer) {
	LdrpFreeUnicodeString(ImportNameU);
    }
    return Status;
}

static BOOLEAN LdrpUnicodeStringHasPrefix(IN PCUNICODE_STRING String,
					  IN PCWSTR Prefix)
{
    UNICODE_STRING PrefixString;
    RtlInitUnicodeString(&PrefixString, Prefix);
    return RtlPrefixUnicodeString(&PrefixString, String, TRUE);
}

static NTSTATUS LdrpResolveDllName(IN PCSTR ImportName,
				   IN OPTIONAL PCWSTR DllPath,
				   OUT PUNICODE_STRING FullDllName)
{
    /*
     * Resolve an import or LdrLoadDll name to the full path stored in the
     * loader database. The algorithm is:
     *
     * 1. Convert the UTF-8 import name to Unicode and select .sys for driver
     *    processes or .dll for normal processes.
     * 2. If the name is already a fully-qualified NT path, retain it verbatim
     *    (adding a default extension if necessary) and skip DLL search.
     * 3. Otherwise select the caller-supplied DllPath. If it is NULL, use the
     *    process default established at loader initialization.
     * 4. Ask RtlDosSearchPath_Ustr to walk the semicolon-separated path list,
     *    append the file name and extension to each entry, and return the first
     *    existing candidate as a full DOS path.
     * 5. Convert the RTL "file not found" statuses to STATUS_DLL_NOT_FOUND.
     * 6. Return an LdrpHeap-owned FullDllName. RtlDosSearchPath_Ustr may return
     *    either its stack caller buffer or a dynamic buffer, so transfer the
     *    dynamic result or copy the stack result before returning.
     */
    UNICODE_STRING ImportNameU = {};
    UNICODE_STRING PathString = {};
    UNICODE_STRING ExtensionString = {};
    UNICODE_STRING CallerBuffer = {};
    UNICODE_STRING DynamicString = {};
    PUNICODE_STRING UsedName = NULL;
    WCHAR FullPathBuffer[MAX_PATH];
    SIZE_T LengthNeeded = 0;
    NTSTATUS Status;

    IF_ERR_GOTO(done, Status, LdrpUtf8ToUnicodeString(ImportName, &ImportNameU));

    RtlInitUnicodeString(&ExtensionString, LdrpDriverProcess ? L".sys" : L".dll");
    /* If an import name begins with \??\, we treat it as a fully-qualified NT
     * object path. Note we do not treat, say \Device\image.dll as a fully-qualified
     * NT object path (despite \Device being an NT object namespace), as in DOS
     * semantics this kind of syntax means that the path is relative to the current
     * drive, and therefore should be passed to the path resolver below to obtain
     * its full NT path string. */
    if (LdrpUnicodeStringHasPrefix(&ImportNameU, L"\\??\\")) {
	Status = LdrpCopyDllNameWithExtension(&ImportNameU, &ExtensionString,
					      FullDllName);
	goto done;
    }

    /* For NULL DllPath we get the current search path from the process parameters.
     * If PEB does not provide a search path, then use the NTDLL default. */
    PWSTR ProcessDllPath = LdrpDefaultPath.Buffer;
    PPEB Peb = NtCurrentPeb();
    if (Peb->ProcessParameters && Peb->ProcessParameters->DllPath.Buffer) {
	ProcessDllPath = Peb->ProcessParameters->DllPath.Buffer;
    }
    RtlInitUnicodeString(&PathString, DllPath ? DllPath : ProcessDllPath);
    if (!PathString.Buffer) {
	/* An empty list intentionally makes relative module names fail. */
	RtlInitUnicodeString(&PathString, L"");
    }
    RtlInitEmptyUnicodeString(&CallerBuffer, FullPathBuffer, sizeof(FullPathBuffer));

    /* Search each path entry, append the name and extension, and verify existence. */
    Status = RtlDosSearchPath_Ustr(0, &PathString, &ImportNameU, &ExtensionString,
				   &CallerBuffer, &DynamicString, &UsedName, NULL,
				   &LengthNeeded);
    if ((Status == STATUS_NO_SUCH_FILE) ||
	(Status == STATUS_OBJECT_NAME_NOT_FOUND)) {
	Status = STATUS_DLL_NOT_FOUND;
    }
    if (!NT_SUCCESS(Status)) {
	goto done;
    }

    if (UsedName == &DynamicString) {
	/* The RTL allocated a path too large for FullPathBuffer. Transfer ownership. */
	*FullDllName = DynamicString;
	DynamicString = (UNICODE_STRING){};
    } else {
	/* The result uses the stack buffer, so copy it to the loader heap. */
	FullDllName->MaximumLength = UsedName->Length + sizeof(UNICODE_NULL);
	FullDllName->Buffer = RtlAllocateHeap(LdrpHeap, 0,
					      FullDllName->MaximumLength);
	if (!FullDllName->Buffer) {
	    Status = STATUS_NO_MEMORY;
	    goto done;
	}
	FullDllName->Length = UsedName->Length;
	RtlCopyMemory(FullDllName->Buffer, UsedName->Buffer, UsedName->Length);
	FullDllName->Buffer[FullDllName->Length / sizeof(WCHAR)] = UNICODE_NULL;
    }

done:
    if (DynamicString.Buffer) {
	RtlFreeUnicodeString(&DynamicString);
    }
    if (ImportNameU.Buffer) {
	LdrpFreeUnicodeString(ImportNameU);
    }
    return Status;
}

/*
 * Load the specified import module. The import name can be a fully qualified
 * path to the dll file, or it can be the base dll name. Relative names are
 * resolved against DllPath, or the process default DLL path if DllPath is NULL.
 */
NTSTATUS LdrpLoadImportModule(IN OPTIONAL PCWSTR DllPath,
			      IN PCSTR ImportName,
			      OUT PLDR_DATA_TABLE_ENTRY *DataTableEntry,
			      OUT OPTIONAL PBOOLEAN Existing)
{
    UNICODE_STRING FullDllName = {};
    PCHAR FullDllPathA = NULL;
    PCHAR BaseDllNameA = NULL;
    NTSTATUS Status = STATUS_SUCCESS;
    PPEB Peb = RtlGetCurrentPeb();

    DPRINT("LdrpLoadImportModule('%ws' '%s' %p %p)\n",
	   DllPath ? DllPath : (
	       (Peb->ProcessParameters && Peb->ProcessParameters->DllPath.Buffer) ?
	       Peb->ProcessParameters->DllPath.Buffer : LdrpDefaultPath.Buffer),
	   ImportName, DataTableEntry, Existing);

    IF_ERR_GOTO(done, Status,
		LdrpGetImportBaseNameUtf8(ImportName, &BaseDllNameA));

    /* Check if it's loaded */
    if (LdrpCheckForLoadedDll(BaseDllNameA, DataTableEntry)) {
	if (Existing) {
	    *Existing = TRUE;
	}
	Status = STATUS_SUCCESS;
	goto done;
    }

    /* We're loading it for the first time */
    if (Existing) {
	*Existing = FALSE;
    }

    IF_ERR_GOTO(done, Status,
		LdrpResolveDllName(ImportName, DllPath, &FullDllName));
    IF_ERR_GOTO(done, Status,
		LdrpUnicodeStringToUtf8String(&FullDllName, &FullDllPathA));

    /* Map it */
    Status = LdrpMapDll(BaseDllNameA, FullDllPathA, TRUE, DataTableEntry);
    if (!NT_SUCCESS(Status)) {
	DPRINT1("LDR: LdrpMapDll failed with status %x for dll %s\n",
		Status, BaseDllNameA);
	goto done;
    }
    assert(*DataTableEntry != NULL);

    /* Walk its import descriptor table */
    Status = LdrpWalkImportDescriptor(DllPath, *DataTableEntry);

    if (NT_SUCCESS(Status)) {
	if ((*DataTableEntry)->Flags & LDRP_IMAGE_NOT_AT_BASE) {
	    /* Set the proper protection for the image if it is relocated. */
	    Status = LdrpSetProtection((*DataTableEntry)->DllBase);
	    if (!NT_SUCCESS(Status)) {
		DPRINT1("LDR: Unable to set protection for image base %p, but keep going\n",
			(*DataTableEntry)->DllBase);
		/* This error is non-fatal, so return success. */
		Status = STATUS_SUCCESS;
	    }
	}
    } else {
	/* In case of failure, we still want the dll to be inserted
	 * into the init-order module list. Do it here. If successful
	 * LdrpWalkImportDescriptor has already inserted the dll. */
	InsertTailList(&Peb->LdrData->InInitializationOrderModuleList,
		       &(*DataTableEntry)->InInitializationOrderLinks);
    }

done:
    if (BaseDllNameA) {
	RtlFreeHeap(LdrpHeap, 0, BaseDllNameA);
    }
    if (FullDllPathA) {
	RtlFreeHeap(LdrpHeap, 0, FullDllPathA);
    }
    if (FullDllName.Buffer) {
	LdrpFreeUnicodeString(FullDllName);
    }
    return Status;
}

/*
 * Load the given dll and increase the load count in its loader database
 * entry (unless the entry is locked).
 */
NTSTATUS LdrpLoadDll(IN OPTIONAL PCWSTR DllPath,
		     IN PCSTR DllName,
		     OUT PVOID *BaseAddress)
{
    PLDR_DATA_TABLE_ENTRY DataTableEntry = NULL;
    RET_ERR(LdrpLoadImportModule(DllPath, DllName, &DataTableEntry, NULL));
    assert(DataTableEntry != NULL);
    if (DataTableEntry->LoadCount != 0xFFFF) {
	DataTableEntry->LoadCount++;
    }
    *BaseAddress = DataTableEntry->DllBase;
    return STATUS_SUCCESS;
}
