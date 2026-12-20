#include "mi.h"
#include "intsafe.h"
#include <ntelf.h>

#ifdef _M_IX86
#define NT_IMAGE_MACHINE IMAGE_FILE_MACHINE_I386
#define ELF_IMAGE_MACHINE ELF_ARCHITECTURE_I386
#elif defined(_M_AMD64)
#define NT_IMAGE_MACHINE IMAGE_FILE_MACHINE_AMD64
#define ELF_IMAGE_MACHINE ELF_ARCHITECTURE_AMD64
#elif defined(_M_ARM64)
#define NT_IMAGE_MACHINE IMAGE_FILE_MACHINE_ARM64
#define ELF_IMAGE_MACHINE ELF_ARCHITECTURE_ARM64
#else
#error "Unsupported architecture"
#endif

#ifdef _WIN64
#define ELF_CLASS   ELF_CLASS64
#else
#define ELF_CLASS   ELF_CLASS32
#endif

#define ELF_IMAGE_STACK_RESERVE	    (1UL << 20)
#define ELF_IMAGE_STACK_COMMIT	    (4 * PAGE_SIZE)

PSECTION MiPhysicalSection;

/*
 * Note: we assume memset(Subsection, 0, sizeof(SUBSECTION)) has been called
 * before this routine is called.
 */
static inline VOID MiInitializeSubSection(IN PSUBSECTION SubSection,
					  IN PIMAGE_SECTION_OBJECT ImageSection)
{
    SubSection->ImageSection = ImageSection;
    InitializeListHead(&SubSection->Link);
}

/* Insert into the subsection list in ascending order of virtual address */
static inline VOID MiInsertSubsectionOrdered(IN PIMAGE_SECTION_OBJECT ImageSection,
					     IN PSUBSECTION SubSection)
{
    PLIST_ENTRY Node = ImageSection->SubSectionList.Flink;
    for (; Node != &ImageSection->SubSectionList; Node = Node->Flink) {
	PSUBSECTION Entry = CONTAINING_RECORD(Node, SUBSECTION, Link);
	if (Entry->SubSectionBase > SubSection->SubSectionBase) {
	    break;
	}
    }
    InsertTailList(Node, &SubSection->Link);
}

/*
 * Parse the PE image headers and populate the given image section object,
 * including the SUBSECTIONs. The number of subsections equals the number of PE
 * sections of the image file plus the zeroth subsection which is the PE image
 * headers. The shared cache map of the file object must be pinned and populated
 * before calling this routine.
 *
 * References:
 *  [1] Microsoft Corporation, "Microsoft Portable Executable and Common Object
 *      File Format Specification", revision 6.0 (February 1999)
 */
#define DIE(...) { MmDbg(__VA_ARGS__); return STATUS_INVALID_IMAGE_FORMAT; }
static NTSTATUS MiParsePeImage(IN PIO_FILE_OBJECT FileObject,
			       IN PIMAGE_SECTION_OBJECT ImageSection,
			       OUT MWORD *pSectionSize)
{
    assert(FileObject);
    assert(FileObject->Fcb);
    assert(FileObject->Fcb->SharedCacheMap);
    assert(ImageSection);
    assert(pSectionSize);

    PIMAGE_NT_HEADERS NtHeader = NULL;
    ULONG64 NtHeaderOffset = 0;
    RET_ERR(RtlImageNtHeaderEx(FileObject->Fcb, &NtHeader, &NtHeaderOffset));
    assert(NtHeader);
    assert(NtHeaderOffset);

    if (NtHeader->FileHeader.Machine != NT_IMAGE_MACHINE) {
	DIE("Invalid image architecture (expected %d, got %d)",
	    NT_IMAGE_MACHINE, NtHeader->FileHeader.Machine);
    }

    ULONG OptHeaderSize = NtHeader->FileHeader.SizeOfOptionalHeader;
    ULONG64 OptHeaderOffset = NtHeaderOffset + FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader);
    PIMAGE_OPTIONAL_HEADER OptHeader = NULL;
    RET_ERR(CcMapData(FileObject->Fcb, OptHeaderOffset, OptHeaderSize,
		      NULL, (PVOID *)&OptHeader));

    /* Make sure the optional header size is big enough */
    if (!RTL_CONTAINS_FIELD(OptHeader, OptHeaderSize, NumberOfRvaAndSizes)) {
        DIE("SizeOfOptionalHeader 0x%x too small\n", OptHeaderSize);
    }

    /* We only process PE files that are native to the architecture, which for
     * i386 is PE32, and for amd64 is PE32+ */
    if (OptHeader->Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC) {
	DIE("Invalid optional header, magic is 0x%x\n", OptHeader->Magic);
    }

    /* Validate section alignment and file alignment. See [1], section 3.4.2 */
    if (OptHeader->SectionAlignment < PAGE_SIZE) {
	if (OptHeader->FileAlignment != OptHeader->SectionAlignment) {
	    DIE("Sections aren't page-aligned and the file alignment isn't the same\n");
	}
    } else if(OptHeader->SectionAlignment < OptHeader->FileAlignment) {
	DIE("The section alignment is smaller than the file alignment\n");
    }
    ULONG SectionAlignment = OptHeader->SectionAlignment;
    ULONG FileAlignment = OptHeader->FileAlignment;
    if (!IsPow2(SectionAlignment) || !IsPow2(FileAlignment)) {
	DIE("The section alignment (%u) and file alignment (%u)"
	    " must both be powers of two\n", SectionAlignment, FileAlignment);
    }
    if (SectionAlignment < PAGE_SIZE) {
	SectionAlignment = PAGE_SIZE;
    }

    /* Validate image base. See [1], section 3.4.2 */
    if (OptHeader->ImageBase % 0x10000) {
	DIE("ImageBase is not aligned on a 64KB boundary\n");
    }
    ImageSection->ImageBase = OptHeader->ImageBase;

    /* Populate image information of the image section object. */
    PSECTION_IMAGE_INFORMATION ImageInformation = &ImageSection->ImageInformation;
    ImageInformation->ImageFileSize = OptHeader->SizeOfImage;
    ImageInformation->MaximumStackSize = OptHeader->SizeOfStackReserve;
    ImageInformation->CommittedStackSize = OptHeader->SizeOfStackCommit;
    ImageInformation->SubSystemType = OptHeader->Subsystem;
    ImageInformation->SubSystemMinorVersion = OptHeader->MinorSubsystemVersion;
    ImageInformation->SubSystemMajorVersion = OptHeader->MajorSubsystemVersion;
    ImageInformation->TransferAddress =
	(PVOID)(OptHeader->ImageBase + OptHeader->AddressOfEntryPoint);
    ImageInformation->ImageContainsCode =
	OptHeader->SizeOfCode && OptHeader->AddressOfEntryPoint;
    ImageInformation->LoaderFlags = OptHeader->LoaderFlags;
    ImageInformation->DllCharacteristics = OptHeader->DllCharacteristics;

    /*
     * Since we don't really implement SxS yet and LD doesn't support
     * /ALLOWISOLATION:NO, hard-code this flag here, which will prevent
     * the loader and other code from doing any .manifest or SxS magic
     * to any binary.
     *
     * This will break applications that depend on SxS when running with
     * real Windows Kernel32/SxS/etc but honestly that's not tested. It
     * will also break them when running on ReactOS once we implement
     * the SxS support -- at which point, duh, this should be removed.
     *
     * But right now, any app depending on SxS is already broken anyway,
     * so this flag only helps.
     */
    ImageInformation->DllCharacteristics |= IMAGE_DLLCHARACTERISTICS_NO_ISOLATION;

    ImageInformation->ImageCharacteristics = NtHeader->FileHeader.Characteristics;
    ImageInformation->Machine = NtHeader->FileHeader.Machine;
    ImageInformation->GpValue = 0;
    ImageInformation->ZeroBits = 0;

    /* Size of the executable's headers. This includes the DOS header and
     * NT headers (the COFF header and the optional header), as well as
     * the section tables. */
    ULONG AllHeadersSize = OptHeader->SizeOfHeaders;
    if (!IS_ALIGNED_BY(AllHeadersSize, FileAlignment)) {
        DIE("SizeOfHeaders is not aligned with file alignment\n");
    }

    /*
     * SECTION HEADERS
     * See [1], section 3.3
     */
    ULONG NumberOfSections = NtHeader->FileHeader.NumberOfSections;
    if (!NumberOfSections) {
	DIE("Image must have at least one section.\n");
    }
    assert(Intsafe_CanMulULong32(NumberOfSections, sizeof(IMAGE_SECTION_HEADER)));
    ULONG SectionHeadersSize = NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (AllHeadersSize < SectionHeadersSize) {
	DIE("SizeOfHeaders is less than number of sections times section header size\n");
    }

    /* The table of section headers is immediately after the optional header. */
    ULONG64 SectionHeadersOffset = OptHeaderOffset + OptHeaderSize;
    PIMAGE_SECTION_HEADER SectionHeaders = NULL;
    RET_ERR(CcMapData(FileObject->Fcb, SectionHeadersOffset, SectionHeadersSize,
		      NULL, (PVOID *)&SectionHeaders));
    assert(SectionHeaders);

    /* Get the RVA for the import address table (if it exists) */
    ULONG IatRva = 0;
    if (RTL_CONTAINS_FIELD(OptHeader, OptHeaderSize, DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT])) {
	IatRva = OptHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress;
    }

    /*
     * Parse the section tables and validate their values before we start
     * building SUBSECTIONS for the image section.
     *
     * See [1], section 4
     */
    MWORD ImageVirtualSize = ALIGN_UP_BY(AllHeadersSize, SectionAlignment);
    for (ULONG i = 0; i < NumberOfSections; i++) {
        /* Validate alignment */
        if (!IS_ALIGNED_BY(SectionHeaders[i].VirtualAddress, SectionAlignment)) {
            DIE("Section %u VirtualAddress is not aligned\n", i);
	}

	/* Validate SizeOfRawData */
        if (SectionHeaders[i].SizeOfRawData &&
	    !Intsafe_CanAddULong32(SectionHeaders[i].PointerToRawData,
				   SectionHeaders[i].SizeOfRawData)) {
	    DIE("SizeOfRawData[%u] too large\n", i);
	}

	MWORD VirtualSize = SectionHeaders[i].Misc.VirtualSize;
	if (VirtualSize == 0) {
            VirtualSize = SectionHeaders[i].SizeOfRawData;
	}
	if (VirtualSize == 0) {
            DIE("Both virtual size and size of raw data for section %d are zero\n", i);
	}

        /* Ensure the in-memory image is no larger than 4GB */
	VirtualSize = ALIGN_UP_BY(VirtualSize, SectionAlignment);
        if (ImageVirtualSize + VirtualSize < ImageVirtualSize) {
            DIE("Total virtual size for PE image is larger than 4GB\n");
	}
	ImageVirtualSize += VirtualSize;
    }

    /*
     * Parse the section headers and allocate SUBSECTIONS for the image section object.
     * One additional subsection (the zeroth subsection) is for the image headers.
     */
    LONG NumSubSections = NumberOfSections + 1;
    MiAllocateArray(SubSectionsArray, PSUBSECTION, NumSubSections, {});
    for (LONG i = 0; i < NumSubSections; i++) {
	MiAllocatePoolEx(SubSection, SUBSECTION,
			 {
			     for (LONG j = 0; j < i; j++) {
				 assert(SubSectionsArray[j]);
				 MiFreePool(SubSectionsArray[j]);
			     }
			     MiFreePool(SubSectionsArray);
			 });
	MiInitializeSubSection(SubSection, ImageSection);
	SubSectionsArray[i] = SubSection;
    }

    /* The zeroth subsection of the image section is the image headers */
    SubSectionsArray[0]->SubSectionSize = ALIGN_UP_BY(AllHeadersSize, SectionAlignment);
    memcpy(SubSectionsArray[0]->Name, "PEIMGHDR", IMAGE_SIZEOF_SHORT_NAME);
    SubSectionsArray[0]->Name[IMAGE_SIZEOF_SHORT_NAME] = '\0';
    SubSectionsArray[0]->FileOffset = 0;
    SubSectionsArray[0]->RawDataSize = AllHeadersSize;
    SubSectionsArray[0]->SubSectionBase = 0;
    SubSectionsArray[0]->ImageCacheFileOffset = ULONG_MAX;
    SubSectionsArray[0]->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    InsertTailList(&ImageSection->SubSectionList, &SubSectionsArray[0]->Link);
    MWORD SectionSize = SubSectionsArray[0]->SubSectionSize;
    ULONG ImageCacheFileSize = SectionSize;

    for (LONG i = 1; i < NumSubSections; i++) {
	SubSectionsArray[i]->RawDataSize = SectionHeaders[i-1].SizeOfRawData;
	SubSectionsArray[i]->FileOffset = SectionHeaders[i-1].PointerToRawData;

        ULONG Characteristics = SectionHeaders[i-1].Characteristics;
        /* Image has no explicit protection. */
        if ((Characteristics & (IMAGE_SCN_MEM_EXECUTE |
				IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE)) == 0) {
            if (Characteristics & IMAGE_SCN_CNT_CODE) {
                Characteristics |= IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
	    }
            if (Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) {
                Characteristics |= IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
	    }
            if (Characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) {
                Characteristics |= IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
	    }
        }

	ULONG VirtualSize = SectionHeaders[i-1].Misc.VirtualSize;
	if (VirtualSize == 0) {
            VirtualSize = SectionHeaders[i-1].SizeOfRawData;
	}
	VirtualSize = ALIGN_UP_BY(VirtualSize, SectionAlignment);

        /* If the section contains the import address table, make it read-write.
	 * TODO: Since many compilers embed the IAT in the .data section, we should
	 * implement copy-on-write for the IAT pages so we can share the rest of the
	 * .data section with other processes. */
	if (IatRva >= SectionHeaders[i-1].VirtualAddress &&
	    IatRva < (SectionHeaders[i-1].VirtualAddress + VirtualSize)) {
	    Characteristics |= IMAGE_SCN_MEM_WRITE;
	}
	SubSectionsArray[i]->Characteristics = Characteristics;

        SubSectionsArray[i]->SubSectionSize = VirtualSize;
        SubSectionsArray[i]->SubSectionBase = SectionHeaders[i-1].VirtualAddress;
	assert(SubSectionsArray[i-1]->SubSectionBase + SubSectionsArray[i-1]->SubSectionSize
	       == SubSectionsArray[i]->SubSectionBase);
	memcpy(SubSectionsArray[i]->Name, SectionHeaders[i-1].Name, IMAGE_SIZEOF_SHORT_NAME);
	SubSectionsArray[i]->Name[IMAGE_SIZEOF_SHORT_NAME] = '\0';

	/* If the section contains code or initialized data and its file offset is
	 * not page-aligned, we add it to the image cache file. Note the image cache
	 * only contains the raw data, not the zero-filled part beyond. */
	if ((Characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA)) &&
	    !IS_PAGE_ALIGNED(SubSectionsArray[i]->FileOffset) &&
	    SubSectionsArray[i]->RawDataSize) {
	    SubSectionsArray[i]->ImageCacheFileOffset = ImageCacheFileSize;
	    ImageCacheFileSize += PAGE_ALIGN_UP(SubSectionsArray[i]->RawDataSize);
	} else {
	    SubSectionsArray[i]->ImageCacheFileOffset = ULONG_MAX;
	}
	SectionSize += VirtualSize;

	MiInsertSubsectionOrdered(ImageSection, SubSectionsArray[i]);
    }
    ImageSection->ImageCacheFileSize = ImageCacheFileSize;
    ImageSection->VirtualSize = SectionSize;

    MiFreePool(SubSectionsArray);
    *pSectionSize = SectionSize;
    return STATUS_SUCCESS;
}

static NTSTATUS MiParseElfImage(IN PIO_FILE_OBJECT FileObject,
				IN PIMAGE_SECTION_OBJECT ImageSection,
				OUT MWORD *pSectionSize)
{
    assert(FileObject);
    assert(FileObject->Fcb);
    assert(FileObject->Fcb->SharedCacheMap);
    assert(ImageSection);
    assert(pSectionSize);

    PELF_HEADER ElfHeader = NULL;
    RET_ERR(CcMapData(FileObject->Fcb, 0, sizeof(ELF_HEADER), NULL, (PVOID *)&ElfHeader));

    if ((ElfHeader->Magic[0] != ELF_MAGIC0) || (ElfHeader->Magic[1] != ELF_MAGIC1) ||
	(ElfHeader->Magic[2] != ELF_MAGIC2) || (ElfHeader->Magic[3] != ELF_MAGIC3)) {
	DIE("Invalid ELF header magic (got 0x%x 0x%x 0x%x 0x%x)\n", ElfHeader->Magic[0],
	    ElfHeader->Magic[1], ElfHeader->Magic[2], ElfHeader->Magic[3]);
    }

    if (ElfHeader->Class != ELF_CLASS) {
	DIE("Invalid ELF class (got %d)\n", ElfHeader->Class);
    }

    if (ElfHeader->ByteOrder != ELF_LITTLE_ENDIAN) {
	DIE("Invalid ELF byte order (got %d)\n", ElfHeader->ByteOrder);
    }

    if (ElfHeader->HeaderVersion != ELF_CURRENT_VERSION) {
	DIE("Invalid ELF header version (got %d)\n", ElfHeader->HeaderVersion);
    }

    if ((ElfHeader->ImageType != ELF_IMAGE_TYPE_DLL) &&
	(ElfHeader->ImageType != ELF_IMAGE_TYPE_EXE)) {
	DIE("Invalid ELF image type (got %d)\n", ElfHeader->ImageType);
    }

    if (ElfHeader->Architecture != ELF_IMAGE_MACHINE) {
	DIE("Invalid ELF image architecture (got %d)\n", ElfHeader->Architecture);
    }

    if (!ElfHeader->EntryPoint) {
	DIE("ELF entry point is NULL\n");
    }

    PELF_PROGRAM_HEADER ProgramHeaders = NULL;
    ULONG ProgramHeaderTableSize = (ULONG)ElfHeader->ProgramHeaderEntrySize *
	ElfHeader->NumberfOfProgramHeaderEntries;
    RET_ERR(CcMapData(FileObject->Fcb, ElfHeader->OffsetToProgramHeaders,
		      ProgramHeaderTableSize, NULL, (PVOID *)&ProgramHeaders));

    ULONG_PTR ImageBase = ULONG_PTR_MAX;
    ULONG NumSubSections = 0;
    BOOLEAN ImageContainsCode = FALSE;
    for (ULONG i = 0; i < ElfHeader->NumberfOfProgramHeaderEntries; i++) {
	if (ProgramHeaders[i].Type != ELF_PROGRAM_HEADER_TYPE_LOAD) {
	    continue;
	}
	if (ProgramHeaders[i].VirtualAddress != ProgramHeaders[i].PhysicalAddress) {
	    DIE("Program header %d virtual address does not match load address\n", i);
	}
	if (!IsPow2(ProgramHeaders[i].Alignment)) {
	    DIE("Program header %d alignment (0x%llx) is not a power of two\n",
		i, (ULONG64)ProgramHeaders[i].Alignment);
	}
	if (ProgramHeaders[i].Alignment < PAGE_SIZE) {
	    DIE("Program header %d alignment (0x%llx) is smaller than page size\n",
		i, (ULONG64)ProgramHeaders[i].Alignment);
	}
	if (!IS_ALIGNED_BY(ProgramHeaders[i].VirtualAddress - ProgramHeaders[i].FileOffset,
			   ProgramHeaders[i].Alignment)) {
	    DIE("Program header %d load address and file offset misaligned\n", i);
	}
	if (!(ProgramHeaders[i].Flags & (ELF_PROGRAM_HEADER_FLAG_EXECUTE |
					 ELF_PROGRAM_HEADER_FLAG_READ |
					 ELF_PROGRAM_HEADER_FLAG_WRITE))) {
	    DIE("Program header %d has none of the r/w/x attributes\n", i);
	}
#ifdef _WIN64
	/* We don't support images larger than 4GB */
	if (ProgramHeaders[i].FileOffset > ULONG_MAX) {
	    DIE("Program header %d file offset is larger than 4GB\n", i);
	}
	if (ProgramHeaders[i].SizeOnDisk > ULONG_MAX) {
	    DIE("Program header %d size on disk is larger than 4GB\n", i);
	}
	if (ProgramHeaders[i].SizeInMemory > ULONG_MAX) {
	    DIE("Program header %d size in memory is larger than 4GB\n", i);
	}
#endif
	if (ImageBase > ProgramHeaders[i].VirtualAddress) {
	    ImageBase = ProgramHeaders[i].VirtualAddress;
	}
	if (ProgramHeaders[i].Flags & ELF_PROGRAM_HEADER_FLAG_EXECUTE) {
	    ImageContainsCode = TRUE;
	}
	NumSubSections++;
    }

    if (!NumSubSections) {
	DIE("ELF image does not contain any loadable segment\n");
    }

    if (ImageBase % PAGE_SIZE) {
	DIE("ELF ImageBase is not aligned on page boundary\n");
    }

    /*
     * Allocate SUBSECTIONS for the image section object.
     */
    MiAllocateArray(SubSectionsArray, PSUBSECTION, NumSubSections, {});
    for (LONG i = 0; i < NumSubSections; i++) {
	MiAllocatePoolEx(SubSection, SUBSECTION,
			 {
			     for (LONG j = 0; j < i; j++) {
				 assert(SubSectionsArray[j]);
				 MiFreePool(SubSectionsArray[j]);
			     }
			     MiFreePool(SubSectionsArray);
			 });
	MiInitializeSubSection(SubSection, ImageSection);
	SubSectionsArray[i] = SubSection;
    }

    ImageSection->ImageBase = ImageBase;

    /* Populate image information of the image section object. */
    PSECTION_IMAGE_INFORMATION ImageInformation = &ImageSection->ImageInformation;
    ImageInformation->ImageFileSize = FileObject->Fcb->FileSize;
    ImageInformation->MaximumStackSize = ELF_IMAGE_STACK_RESERVE;
    ImageInformation->CommittedStackSize = ELF_IMAGE_STACK_COMMIT;
    ImageInformation->SubSystemType = IMAGE_SUBSYSTEM_POSIX_CUI;
    ImageInformation->SubSystemMinorVersion = 0;
    ImageInformation->SubSystemMajorVersion = 0;
    ImageInformation->TransferAddress = (PVOID)ElfHeader->EntryPoint;
    ImageInformation->ImageContainsCode = ImageContainsCode;
    ImageInformation->LoaderFlags = 0;
    ImageInformation->DllCharacteristics = 0;
    ImageInformation->ImageCharacteristics = 0;
    ImageInformation->Machine = NT_IMAGE_MACHINE;
    ImageInformation->GpValue = 0;
    ImageInformation->ZeroBits = 0;

    PSUBSECTION *SubSection = SubSectionsArray;
    for (LONG i = 0; i < ElfHeader->NumberfOfProgramHeaderEntries; i++) {
	if (ProgramHeaders[i].Type != ELF_PROGRAM_HEADER_TYPE_LOAD) {
	    continue;
	}
	ULONG FileOffset = ALIGN_DOWN_BY(ProgramHeaders[i].FileOffset,
					 ProgramHeaders[i].Alignment);
	ULONG NumExtraBytes = ProgramHeaders[i].FileOffset - FileOffset;
	ULONG_PTR VirtualAddress = ALIGN_DOWN_BY(ProgramHeaders[i].VirtualAddress,
						 ProgramHeaders[i].Alignment);
	ULONG SizeOnDisk = ProgramHeaders[i].SizeOnDisk + NumExtraBytes;
	ULONG SizeInMemory = ALIGN_UP_BY(ProgramHeaders[i].SizeInMemory + NumExtraBytes,
					 ProgramHeaders[i].Alignment);
	(*SubSection)->RawDataSize = SizeOnDisk;
	(*SubSection)->FileOffset = FileOffset;

	if (ProgramHeaders[i].Flags & ELF_PROGRAM_HEADER_FLAG_EXECUTE) {
	    (*SubSection)->Characteristics |= IMAGE_SCN_MEM_EXECUTE;
	}
	if (ProgramHeaders[i].Flags & ELF_PROGRAM_HEADER_FLAG_READ) {
	    (*SubSection)->Characteristics |= IMAGE_SCN_MEM_READ;
	}
	if (ProgramHeaders[i].Flags & ELF_PROGRAM_HEADER_FLAG_WRITE) {
	    (*SubSection)->Characteristics |= IMAGE_SCN_MEM_WRITE;
	}

        (*SubSection)->SubSectionSize = SizeInMemory;
        (*SubSection)->SubSectionBase = VirtualAddress - ImageBase;
	memcpy((*SubSection)->Name, "PT_LOAD", sizeof("PT_LOAD"));

	/* Loadable segments in an ELF image must always be page-aligned,
	 * so always use the original file object when mapping the image. */
	(*SubSection)->ImageCacheFileOffset = ULONG_MAX;

	MiInsertSubsectionOrdered(ImageSection, *SubSection);
	SubSection++;
    }

    MiFreePool(SubSectionsArray);
    PSUBSECTION LastSubSection = CONTAINING_RECORD(ImageSection->SubSectionList.Blink,
						   SUBSECTION, Link);
    *pSectionSize = LastSubSection->SubSectionBase + LastSubSection->SubSectionSize;
    return STATUS_SUCCESS;
}
#undef DIE

static VOID MiDeleteImageSectionObject(IN PIMAGE_SECTION_OBJECT ImageSectionObject)
{
    if (ImageSectionObject->ImageCacheFile) {
	if (ImageSectionObject->ImageCacheFile->Fcb) {
	    CcUnpinData(ImageSectionObject->ImageCacheFile->Fcb, 0,
			ImageSectionObject->ImageCacheFile->Fcb->FileSize);
	}
	ObDereferenceObject(ImageSectionObject->ImageCacheFile);
    }
    PIO_FILE_CONTROL_BLOCK Fcb = ImageSectionObject->Fcb;
    LoopOverList(SubSection, &ImageSectionObject->SubSectionList, SUBSECTION, Link) {
	RemoveEntryList(&SubSection->Link);
	MiFreePool(SubSection);
    }
    if (Fcb) {
	assert(Fcb->ImageSectionObject == ImageSectionObject);
	/* Unpin the image file that we pinned in NtCreateSection. */
	CcUnpinData(Fcb, 0, Fcb->FileSize);
	Fcb->ImageSectionObject = NULL;
	if (Fcb->MasterFileObject) {
	    ObDereferenceObject(Fcb->MasterFileObject);
	}
    }
    MiFreePool(ImageSectionObject);
}

static VOID MiSectionPinDataCallback(IN PIO_FILE_CONTROL_BLOCK Fcb,
				     IN ULONG64 FileOffset,
				     IN ULONG64 Length,
				     IN NTSTATUS Status,
				     IN OUT PVOID Context)
{
    PNTSTATUS pStatus = Context;
    *pStatus = Status;
}

static NTSTATUS MiCreateImageFileMap(IN PIO_FILE_OBJECT File,
				     OUT PIMAGE_SECTION_OBJECT *pImageSection,
				     OUT MWORD *pSectionSize)
{
    assert(File);
    assert(File->Fcb);
    assert(pImageSection);
    MiAllocatePool(ImageSection, IMAGE_SECTION_OBJECT);
    InitializeListHead(&ImageSection->SubSectionList);
    InitializeListHead(&ImageSection->SectionList);

    NTSTATUS Status;
    PIO_FILE_OBJECT ImageCacheFile = NULL;
    if (NT_SUCCESS(MiParsePeImage(File, ImageSection, pSectionSize))) {
	ImageSection->Type = PeImageSection;
    } else if (NT_SUCCESS(MiParseElfImage(File, ImageSection, pSectionSize))) {
	ImageSection->Type = ElfImageSection;
    } else {
	Status = STATUS_INVALID_IMAGE_FORMAT;
	goto err;
    }

    /* Check if any two neighboring subsections overlap, and truncate the overlapping
     * part of the first subsection. */
    LoopOverList(SubSection, &ImageSection->SubSectionList, SUBSECTION, Link) {
	PSUBSECTION Next = GetNextEntryList(&SubSection->Link, SUBSECTION, Link,
					    &ImageSection->SubSectionList);
	if (!Next) {
	    break;
	}
	/* Subsection list should be sorted. */
	assert(SubSection->SubSectionBase <= Next->SubSectionBase);
	MWORD VirtualEnd = SubSection->SubSectionBase + SubSection->SubSectionSize;
	if (VirtualEnd > Next->SubSectionBase) {
	    /* PE image files cannot have overlapping sections. */
	    assert(ImageSection->Type == ElfImageSection);
	    SubSection->SubSectionSize = Next->SubSectionBase - SubSection->SubSectionBase;
	    MWORD NewRawDataSize = min(SubSection->RawDataSize, SubSection->SubSectionSize);
	    /* In case where the file offset of the next subsection is zero, point it
	     * to the end of this subsection. The reason is for bss segments, which
	     * has an on-disk-size of zero, linkers usually uses either the file offset
	     * for the previous non-bss segment, ie.
	     *
	     *   LOAD off    0x000ec000 vaddr 0x180eb000 paddr 0x180eb000 align 2**12
	     *        filesz 0x0000438c memsz 0x0000438c flags rw-
	     *   LOAD off    0x000f03a0 vaddr 0x180ef3a0 paddr 0x180ef3a0 align 2**12
	     *        filesz 0x00000000 memsz 0x0000284d flags rw-
	     *
	     * or point it to the first page of the ELF file, ie:
	     *
	     *   LOAD off    0x000ec000 vaddr 0x180eb000 paddr 0x180eb000 align 2**12
	     *        filesz 0x0000438c memsz 0x0000438c flags rw-
	     *   LOAD off    0x000003a0 vaddr 0x180ef3a0 paddr 0x180ef3a0 align 2**12
	     *        filesz 0x00000000 memsz 0x0000284d flags rw-
	     *
	     * In the latter case we need to adjust the file offset of the bss subsection
	     * to point to the end of the previous subsection so MiCommitImageVad will
	     * know where to copy the left-over data of the previous subsection from.
	     */
	    if (!Next->FileOffset) {
		Next->FileOffset = SubSection->FileOffset + SubSection->SubSectionSize;
		/* In this case the raw data size of the next segment should be adjusted
		 * to the size of the left-over data of the previous segment. */
		assert(SubSection->RawDataSize >= NewRawDataSize);
		Next->RawDataSize = min(Next->RawDataSize,
					SubSection->RawDataSize - NewRawDataSize);
	    }
	    SubSection->RawDataSize = NewRawDataSize;
	    /* Merge the section characteristics in case the former subsection has more
	     * access rights than the latter. Note this applies to all the pages of the
	     * latter subsection, whereas the ELF specs only says that the overlapping
	     * pages inherit the page protections of both segments. Therefore userspace
	     * loader is expected to restore the proper memory protection of the latter
	     * subsection once loading is done. */
	    Next->Characteristics |= SubSection->Characteristics;
	}
	if (!SubSection->SubSectionSize) {
	    RemoveEntryList(&SubSection->Link);
	}
    }

    /* Create the image cache file for the image section for the subsections that
     * cannot be directly mapped into memory (because file alignment and section
     * alignment differ). */
    BOOLEAN ImageCacheFilePinned = FALSE;
    if (ImageSection->ImageCacheFileSize) {
	IF_ERR_GOTO(err, Status, IoCreateDevicelessFile(NULL, NULL,
							ImageSection->ImageCacheFileSize,
							0, &ImageCacheFile));
	assert(ImageCacheFile->Fcb);
	IF_ERR_GOTO(err, Status, CcInitializeCacheMap(ImageCacheFile->Fcb, NULL, NULL));
	CcPinDataEx(ImageCacheFile->Fcb, 0, ImageSection->ImageCacheFileSize, FALSE,
		    MiSectionPinDataCallback, &Status);
	if (!NT_SUCCESS(Status)) {
	    goto err;
	}
	ImageCacheFilePinned = TRUE;
    }

    /* Copy the subsections into the image cache file, if needed. */
    LoopOverList(SubSection, &ImageSection->SubSectionList, SUBSECTION, Link) {
	if (SubSection->ImageCacheFileOffset == ULONG_MAX) {
	    continue;
	}
	assert(ImageCacheFile);
	ULONG BytesCopied = 0;
	while (BytesCopied < SubSection->RawDataSize) {
	    ULONG MappedLength;
	    PVOID Buffer;
	    IF_ERR_GOTO(err, Status, CcMapData(ImageCacheFile->Fcb,
					       SubSection->ImageCacheFileOffset + BytesCopied,
					       SubSection->RawDataSize - BytesCopied,
					       &MappedLength, &Buffer));
	    IF_ERR_GOTO(err, Status, CcCopyRead(File->Fcb,
						SubSection->FileOffset + BytesCopied,
						MappedLength, Buffer));
	    BytesCopied += MappedLength;
	}
	assert(BytesCopied == SubSection->RawDataSize);
    }

    assert(File->Fcb);
    assert(File->Fcb->MasterFileObject);
    ObReferenceObjectByPointer(File->Fcb->MasterFileObject);
    File->Fcb->ImageSectionObject = ImageSection;
    ImageSection->Fcb = File->Fcb;
    ImageSection->ImageCacheFile = ImageCacheFile;
    *pImageSection = ImageSection;
    return STATUS_SUCCESS;

err:
    if (ImageSection) {
	MiDeleteImageSectionObject(ImageSection);
    }
    if (ImageCacheFile) {
	if (ImageCacheFilePinned) {
	    CcUnpinData(ImageCacheFile->Fcb, 0, ImageCacheFile->Fcb->FileSize);
	}
	CcUninitializeCacheMap(ImageCacheFile->Fcb);
	ObDereferenceObject(ImageCacheFile);
    }
    return Status;
}

static NTSTATUS MiCreateDataFileMap(IN PIO_FILE_OBJECT File,
				    OUT PDATA_SECTION_OBJECT *pDataSection)
{
    assert(File);
    assert(File->Fcb);
    assert(File->Fcb->MasterFileObject);
    assert(pDataSection);
    MiAllocatePool(DataSection, DATA_SECTION_OBJECT);
    InitializeListHead(&DataSection->SectionList);
    ObReferenceObjectByPointer(File->Fcb->MasterFileObject);
    File->Fcb->DataSectionObject = DataSection;
    DataSection->Fcb = File->Fcb;
    *pDataSection = DataSection;
    return STATUS_SUCCESS;
}

static VOID MiDeleteDataSectionObject(IN PDATA_SECTION_OBJECT DataSectionObject)
{
    PIO_FILE_CONTROL_BLOCK Fcb = DataSectionObject->Fcb;
    if (Fcb) {
	assert(Fcb->DataSectionObject == DataSectionObject);
	Fcb->DataSectionObject = NULL;
	if (Fcb->MasterFileObject) {
	    ObDereferenceObject(Fcb->MasterFileObject);
	}
    }
    MiFreePool(DataSectionObject);
}

/*
 * Creation context for the section object creation routine
 */
typedef struct _SECTION_OBJ_CREATE_CONTEXT {
    PIO_FILE_OBJECT FileObject;
    SIZE_T MaximumSize;
    ULONG PageProtection;
    ULONG Attributes;
    BOOLEAN PhysicalMapping;
} SECTION_OBJ_CREATE_CONTEXT, *PSECTION_OBJ_CREATE_CONTEXT;

FORCEINLINE BOOLEAN MiPageProtectionIsReadOnly(IN ULONG Protection)
{
    Protection &= 0xFF;
    return Protection == PAGE_NOACCESS || Protection == PAGE_READONLY ||
	Protection == PAGE_EXECUTE || Protection == PAGE_EXECUTE_READ;
}

static NTSTATUS MiSectionObjectCreateProc(IN POBJECT Object,
					  IN PVOID CreaCtx)
{
    PSECTION Section = (PSECTION)Object;
    PSECTION_OBJ_CREATE_CONTEXT Ctx = (PSECTION_OBJ_CREATE_CONTEXT)CreaCtx;
    PIO_FILE_OBJECT FileObject = Ctx->FileObject;
    SIZE_T MaximumSize = ALIGN_UP_BY(Ctx->MaximumSize, PAGE_SIZE);
    ULONG Attributes = Ctx->Attributes;
    ULONG PageProtection = Ctx->PageProtection;
    BOOLEAN PhysicalMapping = Ctx->PhysicalMapping;

    InitializeListHead(&Section->VadList);
    Section->Attributes = Attributes;
    Section->PageProtection = PageProtection;

    if (PhysicalMapping) {
	Section->Flags.PhysicalMemory = 1;
	return STATUS_SUCCESS;
    }

    /* If SEC_IMAGE is not specifed, create a data section. */
    if (!(Attributes & SEC_IMAGE)) {
	PDATA_SECTION_OBJECT DataSection = NULL;
	PIO_FILE_OBJECT PageFileObject = NULL;
	if (FileObject) {
	    DataSection = FileObject->Fcb->DataSectionObject;
	    if (MaximumSize > ALIGN_UP_BY(FileObject->Fcb->FileSize, PAGE_SIZE)) {
		return STATUS_SECTION_TOO_BIG;
	    }
	    Section->Size = MaximumSize ? MaximumSize :
		ALIGN_UP_BY(FileObject->Fcb->FileSize, PAGE_SIZE);
	} else {
	    if (!MaximumSize) {
		return STATUS_INVALID_PARAMETER;
	    }
	    /* TODO: for read-only page-file mappings, do not commit memory here since we
	     * can simply map the common zero-page rather than using new pages. NT semantics
	     * forbid one from later changing it to writable, so we do not need to worry about
	     * committing memory in this case. */
	    RET_ERR(IoCreateDevicelessFile(NULL, NULL, MaximumSize, 0, &PageFileObject));
	    if (Attributes & SEC_COMMIT) {
		NTSTATUS Status = STATUS_NTOS_BUG;
		CcPinDataEx(PageFileObject->Fcb, 0, MaximumSize, FALSE,
			    MiSectionPinDataCallback, &Status);
		if (!NT_SUCCESS(Status)) {
		    ObDereferenceObject(PageFileObject);
		    return Status;
		}
	    }
	    Section->Flags.PageFile = 1;
	    FileObject = PageFileObject;
	    Section->Size = MaximumSize;
	}
	if (!DataSection) {
	    NTSTATUS Status = MiCreateDataFileMap(FileObject, &DataSection);
	    /* Note even in the success case we should deref the page file object,
	     * because MiCreateDataFileMap increased its refcount. */
	    if (PageFileObject) {
		ObDereferenceObject(PageFileObject);
	    }
	    if (!NT_SUCCESS(Status)) {
		return Status;
	    }
	}
	assert(DataSection);
	Section->Flags.File = 1;
	Section->DataSectionObject = DataSection;
	InsertTailList(&DataSection->SectionList, &Section->Link);
	return STATUS_SUCCESS;
    }

    assert(FileObject->Fcb);
    PIMAGE_SECTION_OBJECT ImageSection = FileObject->Fcb->ImageSectionObject;

    if (ImageSection) {
	Section->Size = ImageSection->VirtualSize;
    } else {
	RET_ERR(MiCreateImageFileMap(FileObject, &ImageSection, &Section->Size));
	assert(ImageSection != NULL);
    }

    Section->Flags.Image = 1;
    Section->ImageSectionObject = ImageSection;
    InsertTailList(&ImageSection->SectionList, &Section->Link);

    return STATUS_SUCCESS;
}

static VOID MiSectionObjectDeleteProc(IN POBJECT Self)
{
    assert(ObObjectIsType(Self, OBJECT_TYPE_SECTION));
    PSECTION Section = (PSECTION)Self;
    MmDbg("Deleting section object %p\n", Section);
    MmDbgDumpSection(Section);
    /* There shouldn't be any mapped view of this section as we always increase
     * the refcount of the section object when it is mapped. */
    assert(IsListEmpty(&Section->VadList));
    /* We will nonetheless delete the mapped views in order to keep the server
     * data structure consistent. */
    LoopOverList(Vad, &Section->VadList, MMVAD, SectionLink) {
	MmDeleteVad(Vad);
    }
    if (Section->Flags.Image && Section->ImageSectionObject) {
	PIMAGE_SECTION_OBJECT ImageSectionObject = Section->ImageSectionObject;
	assert(ListHasEntry(&ImageSectionObject->SectionList, &Section->Link));
	RemoveEntryList(&Section->Link);
	if (IsListEmpty(&ImageSectionObject->SectionList)) {
	    MiDeleteImageSectionObject(ImageSectionObject);
	}
    } else if (Section->Flags.File && Section->DataSectionObject) {
	PDATA_SECTION_OBJECT DataSectionObject = Section->DataSectionObject;
	assert(ListHasEntry(&DataSectionObject->SectionList, &Section->Link));
	RemoveEntryList(&Section->Link);
	if (IsListEmpty(&DataSectionObject->SectionList)) {
	    MiDeleteDataSectionObject(DataSectionObject);
	}
    }
}

NTSTATUS MmSectionInitialization()
{
    OBJECT_TYPE_INITIALIZER TypeInfo = {
	.CreateProc = MiSectionObjectCreateProc,
	.ParseProc = NULL,
	.OpenProc = NULL,
	.CloseProc = NULL,
	.InsertProc = NULL,
	.RemoveProc = NULL,
	.QueryNameProc = NULL,
	.DeleteProc = MiSectionObjectDeleteProc
    };
    RET_ERR(ObCreateObjectType(OBJECT_TYPE_SECTION,
			       "Section",
			       sizeof(SECTION),
			       TypeInfo));

    /* Create VADs for "hyperspace", which is used for mapping client process
     * pages in the NTOS root task temporarily. The necessary super-structures
     * at starting addresses for 4K page hyperspace and large page hyperspace
     * will be mapped on-demand. */
    RET_ERR(MmReserveVirtualMemory(HYPERSPACE_4K_PAGE_START, 0, LARGE_PAGE_SIZE,
				   0, MEM_RESERVE_MIRRORED_MEMORY, NULL));
    RET_ERR(MmReserveVirtualMemory(HYPERSPACE_LARGE_PAGE_START, 0, LARGE_PAGE_SIZE,
				   0, MEM_RESERVE_MIRRORED_MEMORY, NULL));

    /* Create the singleton physical section. */
    SECTION_OBJ_CREATE_CONTEXT Ctx = {
	.PhysicalMapping = TRUE
    };
    RET_ERR(ObCreateObject(OBJECT_TYPE_SECTION, (POBJECT *)&MiPhysicalSection, &Ctx));
    assert(MiPhysicalSection != NULL);

    return STATUS_SUCCESS;
}

/*
 * Note: before creating an image section, you must pin the image file object so
 * MmCreateSection can inspect its image header. CcPinData takes an async context
 * because it may need to sleep, so we cannot pin it here.
 */
NTSTATUS MmCreateSection(IN OPTIONAL PIO_FILE_OBJECT FileObject,
			 IN SIZE_T MaximumSize,
			 IN ULONG PageProtection,
			 IN ULONG SectionAttributes,
			 OUT PSECTION *SectionObject)
{
    assert(SectionObject != NULL);
    *SectionObject = NULL;

    PSECTION Section = NULL;
    SECTION_OBJ_CREATE_CONTEXT CreaCtx = {
	.FileObject = FileObject,
	.MaximumSize = MaximumSize,
	.PageProtection = PageProtection,
	.Attributes = SectionAttributes
    };
    RET_ERR(ObCreateObject(OBJECT_TYPE_SECTION, (POBJECT *)&Section, &CreaCtx));
    assert(Section != NULL);

    *SectionObject = Section;
    return STATUS_SUCCESS;
}

NTSTATUS MmCreateSectionEx(IN ASYNC_STATE State,
			   IN OPTIONAL PIO_FILE_OBJECT FileObject,
			   IN SIZE_T MaximumSize,
			   IN ULONG PageProtection,
			   IN ULONG SectionAttributes,
			   OUT PSECTION *pSectionObject)
{
    NTSTATUS Status = STATUS_SUCCESS;

    ASYNC_BEGIN(State, Thread);

    /* You cannot create a section object for a non-file-system file object. */
    if (FileObject && !FileObject->Fcb) {
	ASYNC_RETURN(State, STATUS_INVALID_PARAMETER);
    }

    /* For image section creation, we need to load the image file from disk
     * before calling MmCreateSection, because it needs to read the image headers
     * to create the image section. */
    AWAIT_IF(FileObject && (SectionAttributes & SEC_IMAGE), Status, CcPinData,
	     State, FileObject->Fcb, 0, FileObject->Fcb->FileSize);
    if (!NT_SUCCESS(Status)) {
	ASYNC_RETURN(State, Status);
    }

    PSECTION SectionObject = NULL;
    Status = MmCreateSection(FileObject, MaximumSize, PageProtection,
			     SectionAttributes, &SectionObject);

    /* If the section is a PE image section and the section creation failed,
     * we unpin the image file that we pinned above. If image section creation
     * succeeded, the unpinning will be done when the SECTION object is deleted. */
    if (FileObject && (SectionAttributes & SEC_IMAGE) && !NT_SUCCESS(Status)) {
	CcUnpinData(FileObject->Fcb, 0, FileObject->Fcb->FileSize);
    }
    *pSectionObject = SectionObject;

    ASYNC_END(State, Status);
}

static NTSTATUS MiCommitImageVad(IN PMMVAD Vad)
{
    assert(Vad);
    assert(Vad->VSpace);
    assert(Vad->Flags.ImageMap);
    assert(IS_PAGE_ALIGNED(Vad->AvlNode.Key));
    assert(IS_PAGE_ALIGNED(Vad->WindowSize));
    assert(Vad->AvlNode.Key + Vad->WindowSize > Vad->AvlNode.Key);
    PSUBSECTION SubSection = Vad->ImageSectionView.SubSection;
    assert(SubSection);
    assert(SubSection->ImageSection);
    assert(IS_PAGE_ALIGNED(SubSection->SubSectionSize));
    assert(IS_PAGE_ALIGNED(SubSection->SubSectionBase));

    PIO_FILE_CONTROL_BLOCK Fcb = NULL;
    ULONG64 FileOffset = 0;
    if (SubSection->ImageCacheFileOffset != ULONG_MAX) {
	Fcb = SubSection->ImageSection->ImageCacheFile->Fcb;
	FileOffset = SubSection->ImageCacheFileOffset;
    } else {
	Fcb = SubSection->ImageSection->Fcb;
	FileOffset = SubSection->FileOffset;
    }
    if (!Fcb) {
	assert(FALSE);
	return STATUS_INTERNAL_ERROR;
    }

    PAGING_RIGHTS Rights = Vad->Flags.ReadOnly ? MM_RIGHTS_RO : MM_RIGHTS_RW;
    ULONG BytesMapped = 0;
    while (BytesMapped < SubSection->SubSectionSize) {
	ULONG BufferLength = 0;
	PVOID Buffer = NULL;
	assert(IS_PAGE_ALIGNED(BytesMapped));

	ULONG CommitmentSize;
	/* If subsection has raw data, map it so we can copy or mirror it. */
	if (BytesMapped < SubSection->RawDataSize) {
	    RET_ERR(CcMapData(Fcb, FileOffset + BytesMapped,
			      SubSection->RawDataSize - BytesMapped,
			      &BufferLength, &Buffer));
	    assert(BufferLength);
	    assert(Buffer);
	    CommitmentSize = PAGE_ALIGN_UP(BufferLength);
	} else {
	    /* Otherwise, commit the entire region. */
	    CommitmentSize = SubSection->SubSectionSize - BytesMapped;
	}

	BOOLEAN UsePrivatePages;
	if (BytesMapped >= PAGE_ALIGN(SubSection->RawDataSize) &&
	    BytesMapped < PAGE_ALIGN_UP(SubSection->RawDataSize) &&
	    SubSection->ImageCacheFileOffset == ULONG_MAX) {
	    /* If we are mapping the original file object (rather than the image
	     * cache file) beyond the raw data size, do not assume that the file
	     * content beyond the raw data file is zero. Use a private page instead. */
	    UsePrivatePages = TRUE;
	    assert(BufferLength == SubSection->RawDataSize - BytesMapped);
	    BufferLength = min(BufferLength, SubSection->RawDataSize - BytesMapped);
	} else {
	    /* For now we will commit private pages for writable sections.
	     * TODO: Implement copy-on-write for writable sections. */
	    UsePrivatePages = !Vad->Flags.ReadOnly || !Buffer;
	}

	if (UsePrivatePages) {
	    RET_ERR(MmCommitOwnedMemoryEx(Vad->VSpace, Vad->AvlNode.Key + BytesMapped,
					  CommitmentSize, Rights, MM_ATTRIBUTES_DEFAULT,
					  Vad->Flags.LargePages, Buffer, BufferLength));
	} else {
	    RET_ERR(MmMapMirroredMemory(&MiNtosVaddrSpace, (MWORD)Buffer,
					Vad->VSpace, Vad->AvlNode.Key + BytesMapped,
					CommitmentSize, Rights,
					MM_ATTRIBUTES_DEFAULT, FALSE));
	}
	BytesMapped += CommitmentSize;
    }

    return STATUS_SUCCESS;
}

#ifdef MMDBG
static VOID MiDbgDumpImageSectionObject(IN PIMAGE_SECTION_OBJECT ImageSection);
#endif

static NTSTATUS MiMapViewOfImageSection(IN PVIRT_ADDR_SPACE VSpace,
					OUT PLIST_ENTRY VadList,
					IN PIMAGE_SECTION_OBJECT ImageSection,
					IN OUT OPTIONAL MWORD *pBaseAddress,
					OUT OPTIONAL MWORD *pImageVirtualSize,
					IN ULONG HighZeroBits,
					IN ULONG ReserveFlags)
{
    assert(VSpace != NULL);
    assert(ImageSection != NULL);
    /* We create a list to keep track of all the VADs for the subsections,
     * such that when mapping failed (say due to out of memory or cap slot)
     * we can clean up correctly. */
    InitializeListHead(VadList);

    if (ReserveFlags & ~(MEM_RESERVE_TOP_DOWN | MEM_RESERVE_LARGE_PAGES)) {
	return STATUS_INVALID_PARAMETER;
    }

    /* Compute the total in-memory size of the image */
    MWORD ImageVirtualSize = 0;
    LoopOverList(SubSection, &ImageSection->SubSectionList, SUBSECTION, Link) {
	ImageVirtualSize += SubSection->SubSectionSize;
    }

    /* Find an unused address window of ImageVirtualSize. If the user supplied the
     * base address, always map there. If not, try the preferred ImageBase specified
     * in the image file first */
    ULONG TopDownFlag = ReserveFlags & MEM_RESERVE_TOP_DOWN;
    MWORD BaseAddress = ImageSection->ImageBase;
    if ((pBaseAddress != NULL) && (*pBaseAddress != 0)) {
	BaseAddress = *pBaseAddress;
    } else if (!NT_SUCCESS(MmReserveVirtualMemoryEx(VSpace, BaseAddress, 0,
						    ImageVirtualSize, 0, HighZeroBits,
						    MEM_RESERVE_NO_INSERT | TopDownFlag,
						    NULL))) {
	/* We cannot map on the preferred image base. Search from the beginning
	 * of the user address space. */
	PMMVAD ImageVad = NULL;
	RET_ERR(MmReserveVirtualMemoryEx(VSpace, USER_IMAGE_REGION_START,
					 USER_ADDRESS_END,
					 ImageVirtualSize, 0, HighZeroBits,
					 MEM_RESERVE_NO_INSERT | TopDownFlag,
					 &ImageVad));
	assert(ImageVad != NULL);
	BaseAddress = ImageVad->AvlNode.Key;
	assert(BaseAddress >= USER_IMAGE_REGION_START);
	assert(BaseAddress < USER_ADDRESS_END);
	/* Since we have specified MEM_RESERVE_NO_INSERT above we can simply
	 * free the pool memory of ImageVad here. Calling MmDeleteVad would
	 * be incorrect here as the VAD has never been inserted. */
	MiFreePool(ImageVad);
    }

    NTSTATUS Status = STATUS_NTOS_BUG;
    /* For each subsection of the image section object, create a VAD that points
     * to the subsection, and commit the memory pages of that subsection. */
    LoopOverList(SubSection, &ImageSection->SubSectionList, SUBSECTION, Link) {
	PMMVAD Vad = NULL;
	/* If the image needs relocation, we always map the image as read-write. */
	BOOLEAN ReadOnly = (ImageSection->ImageBase == BaseAddress) &&
	    !(SubSection->Characteristics & IMAGE_SCN_MEM_WRITE);
	MWORD Flags = MEM_RESERVE_IMAGE_MAP;
	if (ReadOnly) {
	    Flags |= MEM_RESERVE_READ_ONLY;
	}
	/* If the caller specified it and the PE bss section is large enough,
	 * use large pages to save resources. */
	if ((ReserveFlags & MEM_RESERVE_LARGE_PAGES) && !SubSection->RawDataSize &&
	    SubSection->SubSectionSize >= (LARGE_PAGE_SIZE - PAGE_SIZE)) {
	    Flags |= MEM_RESERVE_LARGE_PAGES;
	}
	IF_ERR_GOTO(err, Status,
		    MmReserveVirtualMemoryEx(VSpace, BaseAddress + SubSection->SubSectionBase,
					     0, SubSection->SubSectionSize, 0, 0, Flags, &Vad));
	assert(Vad != NULL);
	Vad->ImageSectionView.SubSection = SubSection;

	Status = MiCommitImageVad(Vad);
	if (!NT_SUCCESS(Status)) {
#ifdef MMDBG
	    MmDbg("Failed to commit image VAD: %p. Base address %p.\n", Vad,
		  (PVOID)BaseAddress);
	    MmDbgDumpVad(Vad);
	    MmDbg("Image section object %p\n", ImageSection);
	    MiDbgDumpImageSectionObject(ImageSection);
#endif
	    MmDeleteVad(Vad);
	    goto err;
	}
	InsertTailList(VadList, &Vad->SectionLink);
    }

    if (pBaseAddress != NULL) {
	if (*pBaseAddress != 0) {
	    BaseAddress = *pBaseAddress;
	} else {
	    *pBaseAddress = BaseAddress;
	}
    }
    if (pImageVirtualSize != NULL) {
	*pImageVirtualSize = ImageVirtualSize;
    }
    return STATUS_SUCCESS;

err:
    LoopOverList(Vad, VadList, MMVAD, SectionLink) {
	RemoveEntryList(&Vad->SectionLink);
	MmDeleteVad(Vad);
    }
    return Status;
}

static NTSTATUS MiMapViewOfDataSection(IN PVIRT_ADDR_SPACE VSpace,
				       IN PSECTION Section,
				       IN OUT OPTIONAL MWORD *pBaseAddress,
				       IN OUT OPTIONAL ULONG64 *pSectionOffset,
				       IN OUT OPTIONAL MWORD *pViewSize,
				       IN MWORD CommitSize,
				       IN ULONG HighZeroBits,
				       IN ULONG ReserveFlags,
				       IN ULONG PageProtection)
{
    assert(VSpace != NULL);
    assert(Section->Flags.File);
    assert(Section->Size);
    PDATA_SECTION_OBJECT DataSection = Section->DataSectionObject;
    assert(DataSection != NULL);
    assert(DataSection->Fcb);
    assert(DataSection->Fcb->MasterFileObject);
    BOOLEAN FileReadOnly = !DataSection->Fcb->MasterFileObject->WriteAccess;
    BOOLEAN RequestedReadOnly = MiPageProtectionIsReadOnly(PageProtection);
    BOOLEAN SectionReadOnly = Section->PageProtection &&
	MiPageProtectionIsReadOnly(Section->PageProtection);

    if (ReserveFlags & ~(MEM_RESERVE_TOP_DOWN | MEM_RESERVE_LARGE_PAGES)) {
	return STATUS_INVALID_PARAMETER;
    }
    if (!RequestedReadOnly && (FileReadOnly || SectionReadOnly)) {
	return STATUS_SECTION_PROTECTION;
    }
    if (RequestedReadOnly || FileReadOnly) {
	ReserveFlags |= MEM_RESERVE_READ_ONLY;
    }

    if (Section->Flags.PageFile && CommitSize) {
	NTSTATUS Status = STATUS_SUCCESS;
	CcPinDataEx(DataSection->Fcb, 0, CommitSize, FALSE,
		    MiSectionPinDataCallback, &Status);
	if (!NT_SUCCESS(Status)) {
	    return Status;
	}
    }

    ULONG64 SectionOffset = pSectionOffset ?
	ALIGN_DOWN_BY(*pSectionOffset, 1ULL << MM_MINIMUM_LOW_ZERO_BITS) : 0;
    if (SectionOffset >= Section->Size) {
	return STATUS_INVALID_PARAMETER;
    }
    SIZE_T ViewSize = pViewSize ? ALIGN_UP_BY(*pViewSize, PAGE_SIZE) : 0;
    if (!ViewSize) {
	ViewSize = Section->Size - SectionOffset;
    }
    MWORD BaseAddress = pBaseAddress ?
	ALIGN_DOWN_BY(*pBaseAddress, 1ULL << MM_MINIMUM_LOW_ZERO_BITS) : 0;
    PMMVAD Vad = NULL;
    RET_ERR(MmReserveVirtualMemoryEx(VSpace,
				     BaseAddress ? BaseAddress : USER_IMAGE_REGION_START,
				     BaseAddress ? 0 : USER_ADDRESS_END,
				     ViewSize, 0, HighZeroBits,
				     ReserveFlags | MEM_RESERVE_FILE_MAP, &Vad));
    assert(Vad->Flags.FileMap);
    assert(Vad->WindowSize == ViewSize);
    BaseAddress = Vad->AvlNode.Key;
    Vad->Section = Section;
    Vad->DataSectionView.SectionOffset = SectionOffset;
    ObReferenceObjectByPointer(Section);
    InsertTailList(&Section->VadList, &Vad->SectionLink);
    if (pBaseAddress) {
	*pBaseAddress = BaseAddress;
    }
    if (pSectionOffset) {
	*pSectionOffset = SectionOffset;
    }
    if (pViewSize) {
	*pViewSize = ViewSize;
    }
    return STATUS_SUCCESS;
}

/*
 * Map a view of the given section onto the given virtual address space.
 */
NTSTATUS MmMapViewOfSection(IN PVIRT_ADDR_SPACE VSpace,
			    IN PSECTION Section,
			    IN OUT OPTIONAL MWORD *BaseAddress,
			    IN OUT OPTIONAL ULONG64 *SectionOffset,
			    IN OUT OPTIONAL MWORD *ViewSize,
			    IN MWORD CommitSize,
			    IN ULONG HighZeroBits,
			    IN SECTION_INHERIT InheritDisposition,
			    IN ULONG ReserveFlags,
			    IN ULONG AccessProtection)
{
    assert(VSpace != NULL);
    assert(Section != NULL);
    if (Section->Flags.Image) {
	if (SectionOffset != NULL) {
	    return STATUS_INVALID_PARAMETER;
	}
	MWORD ImageVirtualSize;
	LIST_ENTRY VadList;
	RET_ERR(MiMapViewOfImageSection(VSpace, &VadList, Section->ImageSectionObject,
					BaseAddress, &ImageVirtualSize,	HighZeroBits,
					ReserveFlags));
	/* All subsections mapped successfully. Link the VADs to the section */
	LoopOverList(Vad, &VadList, MMVAD, SectionLink) {
	    Vad->Section = Section;
	    ObReferenceObjectByPointer(Section);
	}
	AppendTailListHead(&Section->VadList, &VadList);

	if (ViewSize != NULL) {
	    *ViewSize = ImageVirtualSize;
	}
	return STATUS_SUCCESS;
    } else if (Section->Flags.File) {
	return MiMapViewOfDataSection(VSpace, Section,
				      BaseAddress, SectionOffset, ViewSize, CommitSize,
				      HighZeroBits, ReserveFlags, AccessProtection);
    } else if (Section->Flags.PhysicalMemory) {
	if (!BaseAddress || !*BaseAddress || !SectionOffset || !ViewSize || !*ViewSize) {
	    return STATUS_INVALID_PARAMETER;
	}
	PMMVAD Vad = NULL;
	MEMORY_CACHING_TYPE CacheType = MmCached;
	if (AccessProtection & PAGE_NOCACHE) {
	    CacheType = MmNonCached;
	} else if (AccessProtection & PAGE_WRITECOMBINE) {
	    CacheType = MmWriteCombined;
	}
	ULONG Flags = MM_MAP_IO_SPACE_LARGE_PAGE;
	if (AccessProtection & PAGE_READONLY) {
	    Flags |= MM_MAP_IO_SPACE_READ_ONLY;
	}
	RET_ERR(MmMapIoSpaceEx(VSpace, *BaseAddress, 0, *ViewSize, 0,
			       *SectionOffset, CacheType, Flags, BaseAddress, &Vad));
	ObReferenceObjectByPointer(Section);
	Vad->Section = Section;
	InsertTailList(&Section->VadList, &Vad->SectionLink);
	return STATUS_SUCCESS;
    }
    assert(FALSE);
    KeBugCheckMsg("MmMapViewOfSection: Unreachable code reached.\n");
    return STATUS_NTOS_BUG;
}

NTSTATUS MmUnmapViewOfSection(IN PVIRT_ADDR_SPACE VSpace,
                              IN PVOID BaseAddress)
{
    PMMVAD Vad = MiVSpaceFindVadNode(VSpace, (MWORD)BaseAddress);
    if (!Vad || !(Vad->Flags.FileMap || Vad->Flags.ImageMap || Vad->Flags.PhysicalMapping)) {
	return STATUS_INVALID_ADDRESS;
    }
    PSECTION Section = Vad->Section;
    if (Section->Flags.Image) {
	/* Find all the subsections of the image section and delete all of them. */
	PSUBSECTION SubSection = Vad->ImageSectionView.SubSection;
	assert(SubSection);
	assert(SubSection->ImageSection == Section->ImageSectionObject);
	assert(Vad->AvlNode.Key >= SubSection->SubSectionBase);
	MWORD ImageBase = Vad->AvlNode.Key - SubSection->SubSectionBase;
	LoopOverList(Entry, &SubSection->ImageSection->SubSectionList, SUBSECTION, Link) {
	    MmUnmapRegion(VSpace, ImageBase + Entry->SubSectionBase);
	}
    } else {
	MmDeleteVad(Vad);
    }
    return STATUS_SUCCESS;
}

NTSTATUS NtCreateSection(IN ASYNC_STATE State,
                         OUT HANDLE *SectionHandle,
                         IN ACCESS_MASK DesiredAccess,
                         IN OPTIONAL OB_OBJECT_ATTRIBUTES ObjectAttributes,
                         IN OPTIONAL PLARGE_INTEGER MaximumSize,
                         IN ULONG SectionPageProtection,
                         IN ULONG SectionAttributes,
                         IN HANDLE FileHandle)
{
    NTSTATUS Status;

    ASYNC_BEGIN(State, Thread, Locals, {
	    PIO_FILE_OBJECT FileObject;
	    PSECTION Section;
	});

    Locals->FileObject = NULL;

    if (FileHandle) {
	ASYNC_RET_ERR(State, ObReferenceObjectByHandle(Thread, FileHandle,
						       FILE_READ_DATA,
						       OBJECT_TYPE_FILE,
						       (POBJECT *)&Locals->FileObject,
						       NULL));
	assert(Locals->FileObject);
	if (Locals->FileObject->Zombie) {
	    Status = STATUS_FILE_FORCED_CLOSED;
	    goto out;
	}
	if (Locals->FileObject->Fcb &&
	    !Locals->FileObject->Fcb->MasterFileObject->WriteAccess &&
	    !(SectionAttributes & SEC_IMAGE) &&
	    !MiPageProtectionIsReadOnly(SectionPageProtection)) {
	    Status = STATUS_ACCESS_DENIED;
	    goto out;
	}
    }

    AWAIT(Status, MmCreateSectionEx, State, Locals->FileObject,
	  MaximumSize ? MaximumSize->QuadPart : 0, SectionPageProtection,
	  SectionAttributes, &Locals->Section);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    assert(Locals->Section);
    assert(SectionHandle);
    Status = ObCreateHandle(Thread->Process, Locals->Section, DesiredAccess,
			    ObjectAttributes.Attributes & (OBJ_INHERIT | OBJ_KERNEL_HANDLE),
			    FALSE, SectionHandle, NULL);
    if (!NT_SUCCESS(Status)) {
	ObDereferenceObject(Locals->Section);
    }
    /* Note here since NT semantics requires that section objects be always created
     * as temporary objects by default, we decrease the refcount from two (one from
     * ObCreateObject, one from ObCreateHandle) to one so a subsequent NtClose will
     * delete the section if no other reference to the section has been made. */
    ObMakeTemporaryObject(Locals->Section);

out:
    if (Locals->FileObject) {
	ObDereferenceObject(Locals->FileObject);
    }
    ASYNC_END(State, Status);
}

NTSTATUS NtOpenSection(IN ASYNC_STATE State,
		       OUT HANDLE *SectionHandle,
		       IN ACCESS_MASK DesiredAccess,
		       IN OB_OBJECT_ATTRIBUTES ObjectAttributes)
{
    UNIMPLEMENTED;
}

NTSTATUS NtMapViewOfSection(IN ASYNC_STATE AsyncState,
                            IN HANDLE SectionHandle,
                            IN HANDLE ProcessHandle,
                            IN OUT OPTIONAL PPVOID BaseAddress,
                            IN ULONG_PTR HighZeroBits,
                            IN SIZE_T CommitSize,
                            IN OUT OPTIONAL PLARGE_INTEGER SectionOffset,
                            IN OUT PSIZE_T ViewSize,
                            IN SECTION_INHERIT InheritDisposition,
                            IN ULONG AllocationType,
                            IN ULONG AccessProtection)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);

    /* On 64-bit systems the HighZeroBits parameter is interpreted as a bit mask if
     * it is greater than or equal to 32. Convert the bit mask to the number of bits
     * in this case. */
#ifdef _WIN64
    if (HighZeroBits >= 32) {
        HighZeroBits = 64 - RtlFindMostSignificantBit(HighZeroBits) - 1;
    } else if (HighZeroBits) {
	/* The high 32-bits of the allocated address are also required to be zero,
	 * in order to retain compatibility with 32-bit systems. Therefore we need
	 * to increase HighZeroBits by 32. */
	HighZeroBits += 32;
    }
#endif

    if (HighZeroBits > MM_MAXIMUM_HIGH_ZERO_BITS) {
        return STATUS_INVALID_PARAMETER_4;
    }

    if (AllocationType & !(MEM_LARGE_PAGES | MEM_TOP_DOWN | MEM_RESERVE)) {
	return STATUS_INVALID_PARAMETER_9;
    }

    /* TODO: Make sure AccessProtection is compatible with the page proection
     * of the section object (specified in NtCreateSection). */
    ULONG ReserveFlags = 0;
    if (AllocationType & MEM_LARGE_PAGES) {
	ReserveFlags |= MEM_RESERVE_LARGE_PAGES;
    }
    if (AllocationType & MEM_TOP_DOWN) {
	ReserveFlags |= MEM_RESERVE_TOP_DOWN;
    }

    PSECTION Section = NULL;
    PPROCESS Process = NULL;
    NTSTATUS Status;

    /* MmMapViewOfSection validates the requested protection against the section. */
    IF_ERR_GOTO(out, Status, ObReferenceObjectByHandle(Thread, SectionHandle, 0,
						       OBJECT_TYPE_SECTION,
						       (POBJECT *)&Section, NULL));
    IF_ERR_GOTO(out, Status, ObReferenceObjectByHandle(Thread, ProcessHandle,
						       PROCESS_VM_OPERATION,
						       OBJECT_TYPE_PROCESS,
						       (POBJECT *)&Process, NULL));
    Status = MmMapViewOfSection(&Process->VSpace, Section, (MWORD *)BaseAddress,
				(ULONG64 *)SectionOffset, (MWORD *)ViewSize,
				CommitSize, HighZeroBits, InheritDisposition,
				ReserveFlags, AccessProtection);

out:
    if (Section) {
	ObDereferenceObject(Section);
    }
    if (Process) {
	ObDereferenceObject(Process);
    }
    return Status;
}

NTSTATUS NtUnmapViewOfSection(IN ASYNC_STATE AsyncState,
                              IN HANDLE ProcessHandle,
                              IN PVOID BaseAddress)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    PPROCESS Process = NULL;
    NTSTATUS Status;

    IF_ERR_GOTO(out, Status, ObReferenceObjectByHandle(Thread, ProcessHandle,
						       PROCESS_VM_OPERATION,
						       OBJECT_TYPE_PROCESS,
						       (POBJECT *)&Process, NULL));

    Status = MmUnmapViewOfSection(&Process->VSpace, BaseAddress);

out:
    if (Process) {
	ObDereferenceObject(Process);
    }
    return Status;
}

NTSTATUS NtQuerySection(IN ASYNC_STATE State,
                        IN HANDLE SectionHandle,
                        IN SECTION_INFORMATION_CLASS SectionInformationClass,
                        IN PVOID SectionInformationBuffer,
                        IN ULONG SectionInformationLength,
                        OUT ULONG *ReturnLength)
{
    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    assert(ReturnLength);
    if (SectionHandle == NULL) {
	return STATUS_INVALID_HANDLE;
    }
    switch (SectionInformationClass) {
    case SectionBasicInformation:
	if (SectionInformationLength < sizeof(SECTION_BASIC_INFORMATION)) {
	    return STATUS_INFO_LENGTH_MISMATCH;
	}
	break;
    case SectionImageInformation:
	if (SectionInformationLength < sizeof(SECTION_IMAGE_INFORMATION)) {
	    return STATUS_INFO_LENGTH_MISMATCH;
	}
	break;
    default:
	return STATUS_INVALID_INFO_CLASS;
    }

    PSECTION Section = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, SectionHandle,
				      SECTION_QUERY, OBJECT_TYPE_SECTION,
				      (POBJECT *)&Section, NULL));

    NTSTATUS Status = STATUS_SUCCESS;
    if (SectionInformationClass == SectionBasicInformation) {
	PSECTION_BASIC_INFORMATION Info = (PSECTION_BASIC_INFORMATION)SectionInformationBuffer;
	if (Section->Flags.Image) {
	    assert(Section->ImageSectionObject);
	    Info->BaseAddress = (PVOID)Section->ImageSectionObject->ImageBase;
	} else {
	    Info->BaseAddress = 0;
	}
	Info->Attributes = Section->Attributes;
	Info->Size.QuadPart = Section->Size;
	*ReturnLength = sizeof(SECTION_BASIC_INFORMATION);
    } else {
	assert(SectionInformationClass == SectionImageInformation);
	if (Section->Flags.Image) {
	    *((PSECTION_IMAGE_INFORMATION)SectionInformationBuffer) =
		Section->ImageSectionObject->ImageInformation;
	    *ReturnLength = sizeof(SECTION_IMAGE_INFORMATION);
	} else {
	    *ReturnLength = 0;
	    Status = STATUS_INVALID_INFO_CLASS;
	}
    }
    ObDereferenceObject(Section);
    return Status;
}

#ifdef MMDBG
static VOID MiDbgDumpSubSection(IN PSUBSECTION SubSection)
{
    MmDbgPrint("Dumping sub-section %p\n", SubSection);
    if (SubSection == NULL) {
	MmDbgPrint("    (nil)\n");
	return;
    }
    MmDbgPrint("    parent image section object = %p\n", SubSection->ImageSection);
    MmDbgPrint("    sub-section name = %s\n", SubSection->Name);
    MmDbgPrint("    sub-section size = 0x%x\n", SubSection->SubSectionSize);
    MmDbgPrint("    starting file offset = 0x%x\n", SubSection->FileOffset);
    MmDbgPrint("    raw data size = 0x%x\n", SubSection->RawDataSize);
    MmDbgPrint("    sub-section base = 0x%x\n", SubSection->SubSectionBase);
    MmDbgPrint("    image cache file offset = 0x%x\n", SubSection->ImageCacheFileOffset);
    MmDbgPrint("    characteristics = 0x%x\n", SubSection->Characteristics);
}

static VOID MiDbgDumpImageSectionObject(IN PIMAGE_SECTION_OBJECT ImageSection)
{
    MmDbgPrint("Dumping image section object %p\n", ImageSection);
    if (ImageSection == NULL) {
	MmDbgPrint("    (nil)\n");
	return;
    }
    MmDbgPrint("    Number of subsections = %zd\n",
	       (MWORD)GetListLength(&ImageSection->SubSectionList));
    MmDbgPrint("    Image base = %p\n", (PVOID) ImageSection->ImageBase);
    MmDbgPrint("    TransferAddress = %p\n",
	       (PVOID)ImageSection->ImageInformation.TransferAddress);
    MmDbgPrint("    ZeroBits = 0x%x\n",
	       ImageSection->ImageInformation.ZeroBits);
    MmDbgPrint("    MaximumStackSize = 0x%zx\n",
	       (MWORD)ImageSection->ImageInformation.MaximumStackSize);
    MmDbgPrint("    CommittedStackSize = 0x%zx\n",
	       (MWORD)ImageSection->ImageInformation.CommittedStackSize);
    MmDbgPrint("    SubSystemType = 0x%x\n",
	       ImageSection->ImageInformation.SubSystemType);
    MmDbgPrint("    SubSystemMinorVersion = 0x%x\n",
	       ImageSection->ImageInformation.SubSystemMinorVersion);
    MmDbgPrint("    SubSystemMajorVersion = 0x%x\n",
	       ImageSection->ImageInformation.SubSystemMajorVersion);
    MmDbgPrint("    GpValue = 0x%x\n",
	       ImageSection->ImageInformation.GpValue);
    MmDbgPrint("    ImageCharacteristics = 0x%x\n",
	       ImageSection->ImageInformation.ImageCharacteristics);
    MmDbgPrint("    DllCharacteristics = 0x%x\n",
	       ImageSection->ImageInformation.DllCharacteristics);
    MmDbgPrint("    Machine = 0x%x\n",
	       ImageSection->ImageInformation.Machine);
    if (ImageSection->ImageInformation.ImageContainsCode) {
	MmDbgPrint("    Image contains code\n");
    } else {
	MmDbgPrint("    Image does not contain code\n");
    }
    MmDbgPrint("    ImageFlags = 0x%x\n",
	       ImageSection->ImageInformation.ImageFlags);
    MmDbgPrint("    LoaderFlags = 0x%x\n",
	       ImageSection->ImageInformation.LoaderFlags);
    MmDbgPrint("    ImageFileSize = 0x%x\n",
	       ImageSection->ImageInformation.ImageFileSize);
    MmDbgPrint("    CheckSum = 0x%x\n",
	       ImageSection->ImageInformation.CheckSum);
    MmDbgPrint("    Fcb = %p\n", ImageSection->Fcb);
    MmDbgPrint("    ImageCacheFileSize = 0x%x\n", ImageSection->ImageCacheFileSize);
    MmDbgPrint("    ImageCacheFile = %p\n", ImageSection->ImageCacheFile);
    IoDbgDumpFileObject(ImageSection->ImageCacheFile, 4);
    MmDbgPrint("    Section objects:\n");
    LoopOverList(SectionObject, &ImageSection->SectionList, SECTION, Link) {
	MmDbgPrint("      %p\n", SectionObject);
    }
    LoopOverList(SubSection, &ImageSection->SubSectionList, SUBSECTION, Link) {
	MiDbgDumpSubSection(SubSection);
    }
}

static VOID MiDbgDumpDataSectionObject(IN PDATA_SECTION_OBJECT DataSection)
{
    MmDbgPrint("Dumping data section object %p\n", DataSection);
    if (DataSection == NULL) {
	MmDbgPrint("    (nil)\n");
	return;
    }
    MmDbgPrint("    Fcb = %p\n", DataSection->Fcb);
    MmDbgPrint("    Section objects:\n");
    LoopOverList(SectionObject, &DataSection->SectionList, SECTION, Link) {
	MmDbgPrint("      %p\n", SectionObject);
    }
}
#endif

VOID MmDbgDumpSection(PSECTION Section)
{
#ifdef MMDBG
    MmDbgPrint("Dumping section %p (refcount %lld)\n", Section,
	       OBJECT_TO_OBJECT_HEADER(Section)->RefCount);
    if (Section == NULL) {
	MmDbgPrint("    (nil)\n");
    }
    MmDbgPrint("    Flags: %s%s%s%s\n",
	       Section->Flags.Image ? " image" : "",
	       Section->Flags.File ? " file" : "",
	       Section->Flags.PageFile ? " page-file" : "",
	       Section->Flags.PhysicalMemory ? " physical-memory" : "");
    ObDbgDumpObjectHandles(Section, 4);
    if (Section->Flags.Image) {
	MiDbgDumpImageSectionObject(Section->ImageSectionObject);
    } else {
	MiDbgDumpDataSectionObject(Section->DataSectionObject);
    }
    MmDbgPrint("    VADs:\n");
    LoopOverList(Vad, &Section->VadList, MMVAD, SectionLink) {
	MmDbgDumpVad(Vad);
    }
#endif
}
