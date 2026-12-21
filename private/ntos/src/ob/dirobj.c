#include "obp.h"

#define OBP_DIROBJ_HASH_BUCKETS 37
typedef struct _OBJECT_DIRECTORY {
    LIST_ENTRY HashBuckets[OBP_DIROBJ_HASH_BUCKETS];
} OBJECT_DIRECTORY;

typedef struct _OBJECT_DIRECTORY_ENTRY {
    LIST_ENTRY ChainLink;
    POBJECT Object;
    PCSTR ObjectName;
    POBJECT_DIRECTORY Parent;
} OBJECT_DIRECTORY_ENTRY, *POBJECT_DIRECTORY_ENTRY;

POBJECT_DIRECTORY ObpRootObjectDirectory;

/*
 * Called when Executive components attempt to create a new
 * directory in the object hierarchy.
 */
static NTSTATUS ObpDirectoryObjectCreateProc(IN POBJECT Self,
					     IN PVOID CreaCtx)
{
    POBJECT_DIRECTORY Directory = (POBJECT_DIRECTORY)Self;
    assert(Self != NULL);

    for (int i = 0; i < OBP_DIROBJ_HASH_BUCKETS; i++) {
	InitializeListHead(&Directory->HashBuckets[i]);
    }
    return STATUS_SUCCESS;
}

/* Compute the hash index of the given string. */
static inline ULONG ObpDirectoryEntryHashIndex(IN PCSTR Str,
					       IN ULONG Length) /* Excluding trailing '\0' */
{
    ULONG Hash = RtlpHashStringEx(Str, Length);
    return Hash % OBP_DIROBJ_HASH_BUCKETS;
}

/* Looks up a named object under an object directory */
static NTSTATUS ObpLookupDirectoryEntry(IN POBJECT_DIRECTORY Directory,
					IN PCSTR Name,
					IN ULONG Length, /* Excluding trailing '\0' */
					IN BOOLEAN CaseInsensitive,
					OUT POBJECT *FoundObject,
					OUT OPTIONAL POBJECT_DIRECTORY_ENTRY *DirectoryEntry)
{
    assert(Directory != NULL);
    assert(Name != NULL);
    assert(FoundObject != NULL);

    ULONG HashIndex = ObpDirectoryEntryHashIndex(Name, Length);
    assert(HashIndex < OBP_DIROBJ_HASH_BUCKETS);
    *FoundObject = NULL;
    LoopOverList(Entry, &Directory->HashBuckets[HashIndex],
		 OBJECT_DIRECTORY_ENTRY, ChainLink) {
	assert(Entry != NULL);
	assert(Entry->Object != NULL);
	ObDbg("Checking object %s\n", Entry->ObjectName);
	if (strlen(Entry->ObjectName) != Length) {
	    continue;
	}
	INT (*Comparer)(PCSTR, PCSTR, ULONG_PTR) = CaseInsensitive ? _strnicmp : strncmp;
	if (!Comparer(Name, Entry->ObjectName, Length)) {
	    ObDbg("Found object name = %s\n", Entry->ObjectName);
	    *FoundObject = Entry->Object;
	    if (DirectoryEntry != NULL) {
		*DirectoryEntry = Entry;
	    }
	}
    }

    if (*FoundObject == NULL) {
	return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    return STATUS_SUCCESS;
}

FORCEINLINE NTSTATUS ObpDirectoryObjectSearchObject(IN POBJECT_DIRECTORY Directory,
						    IN PCSTR Name,
						    IN ULONG Length, /* Excluding trailing '\0' */
						    IN BOOLEAN CaseInsensitive,
						    OUT POBJECT *FoundObject)
{
    return ObpLookupDirectoryEntry(Directory, Name, Length, CaseInsensitive,
				   FoundObject, NULL);
}

/*
 * Called when the Object Manager attempts to parse a path
 * under the object directory.
 */
static NTSTATUS ObpDirectoryObjectParseProc(IN POBJECT Self,
					    IN PCSTR Path,
					    IN BOOLEAN CaseInsensitive,
					    OUT POBJECT *FoundObject,
					    OUT PCSTR *RemainingPath)
{
    POBJECT_DIRECTORY Directory = (POBJECT_DIRECTORY)Self;
    ObDbg("Trying to parse Path = %s case-%s\n", Path,
	  CaseInsensitive ? "insensitively" : "sensitively");
    assert(Self != NULL);
    assert(Path != NULL);
    assert(FoundObject != NULL);
    assert(RemainingPath != NULL);
    *RemainingPath = Path;

    /* Skip the leading path separator. */
    if (Path[0] == OBJ_NAME_PATH_SEPARATOR) {
	Path++;
    }

    /* If the Path is empty, stop parsing. */
    if (Path[0] == '\0') {
	return STATUS_NTOS_STOP_PARSING;
    }

    ULONG NameLength = ObLocateFirstPathSeparator(Path);
    if (NameLength == 0) {
	return STATUS_OBJECT_NAME_INVALID;
    }

    /* Look for the named object under the directory. */
    RET_ERR_EX(ObpDirectoryObjectSearchObject(Directory, Path, NameLength,
					     CaseInsensitive, FoundObject),
	       {
		   ObDbg("Path %s not found\n", Path);
		   *FoundObject = NULL;
	       });
    *RemainingPath = Path + NameLength;
    ObDbg("Parse successful. RemainingPath = %s\n", *RemainingPath);
    return STATUS_SUCCESS;
}

static NTSTATUS IopDirectoryObjectOpenProc(IN ASYNC_STATE State,
					   IN POBJECT Object,
					   IN PCSTR SubPath,
					   IN ACCESS_MASK DesiredAccess,
					   IN ULONG Attributes,
					   IN POB_OPEN_CONTEXT OpenContext,
					   OUT POBJECT *pOpenedInstance,
					   OUT PCSTR *pRemainingPath)
{
    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    assert(Object != NULL);
    assert(SubPath != NULL);
    assert(pOpenedInstance != NULL);
    assert(ObObjectIsType(Object, OBJECT_TYPE_DIRECTORY));

    *pRemainingPath = SubPath;
    /* Skip the leading path separator. */
    if (SubPath[0] == OBJ_NAME_PATH_SEPARATOR) {
	SubPath++;
    }
    if (*SubPath != '\0') {
	return STATUS_OBJECT_NAME_INVALID;
    }
    POBJECT_DIRECTORY DirObj = Object;
    if (OpenContext && OpenContext->Type == OPEN_CONTEXT_DEVICE_OPEN) {
	/* If we are opening an object directory as a file, look for the file
	 * object with name ".". This is so in the very early stage of the boot
	 * ntdll can open a file handle to the boot modules directory. */
	RET_ERR(ObpDirectoryObjectSearchObject(DirObj, ".", 1,
					       FALSE, pOpenedInstance));
	PIO_FILE_OBJECT FileObj = *pOpenedInstance;
	/* If the directory file was marked as read-only, deny write access. */
	if ((!FileObj->SharedWrite || !FileObj->WriteAccess) &&
	    IoWriteAccessDesired(DesiredAccess)) {
	    *pOpenedInstance = NULL;
	    return STATUS_ACCESS_DENIED;
	}
	ObReferenceObjectByPointer(*pOpenedInstance);
	*pRemainingPath = SubPath;
    } else {
	/* At this point the subpath should be fully parsed, so return error
	 * if we have any trailing characters. */
	if (SubPath[0]) {
	    return STATUS_OBJECT_TYPE_MISMATCH;
	}
	ObReferenceObjectByPointer(DirObj);
	*pOpenedInstance = DirObj;
	*pRemainingPath = SubPath;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ObpDirectoryObjectCloseProc(IN ASYNC_STATE State,
					    IN POBJECT Object)
{
    /* Do nothing */
    return STATUS_SUCCESS;
}

static NTSTATUS ObpDirectoryObjectInsertObject(IN POBJECT_DIRECTORY Directory,
					       IN POBJECT Object,
					       IN PCSTR Name,
					       IN ULONG NameLength)
{
    ObDbg("Inserting object %p name %s (len 0x%x) into directory %p\n",
	  Object, Name, NameLength, Directory);
    /* Object name must not be empty. */
    assert(Name[0]);
    /* Object name must not contain the OBJ_NAME_PATH_SEPARATOR */
    for (ULONG i = 0; i < NameLength; i++) {
	if (Name[i] == OBJ_NAME_PATH_SEPARATOR) {
	    assert(FALSE);
	    return STATUS_OBJECT_PATH_INVALID;
	}
    }

    PCHAR ObjectName = RtlDuplicateStringEx(Name, NameLength, NTOS_OB_TAG);
    if (!ObjectName) {
	return STATUS_INSUFFICIENT_RESOURCES;
    }

    ObpAllocatePoolEx(DirectoryEntry, OBJECT_DIRECTORY_ENTRY,
		      sizeof(OBJECT_DIRECTORY_ENTRY), ObpFreePool(ObjectName));
    DirectoryEntry->Object = Object;
    DirectoryEntry->ObjectName = ObjectName;
    DirectoryEntry->Parent = Directory;
    OBJECT_TO_OBJECT_HEADER(Object)->ParentLink = DirectoryEntry;

    MWORD HashIndex = ObpDirectoryEntryHashIndex(Name, NameLength);
    assert(HashIndex < OBP_DIROBJ_HASH_BUCKETS);
    InsertHeadList(&Directory->HashBuckets[HashIndex], &DirectoryEntry->ChainLink);
    return STATUS_SUCCESS;
}

/*
 * Insert the object with the given path under the directory object, creating
 * the intermediate directory objects along the object path if necessary.
 * If the path string ends with '\', the object will be inserted with the given
 * EmptyObjectName.
 */
NTSTATUS ObDirectoryObjectInsertPath(IN POBJECT_DIRECTORY Directory,
				     IN POBJECT Object,
				     IN PCSTR Path,
				     IN PCSTR EmptyObjectName,
				     IN BOOLEAN CaseInsensitive)
{
    if (!Directory) {
	return STATUS_INVALID_PARAMETER;
    }
    if (!ObObjectIsType(Directory, OBJECT_TYPE_DIRECTORY)) {
	return STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (!Path || Path[0] == OBJ_NAME_PATH_SEPARATOR) {
	return STATUS_OBJECT_PATH_INVALID;
    }

    ULONG Sep = ObLocateFirstPathSeparator(Path);
    while (Sep && Path[Sep] == OBJ_NAME_PATH_SEPARATOR) {
	POBJECT_DIRECTORY ChildDir = NULL;
	NTSTATUS Status = ObpLookupDirectoryEntry(Directory, Path, Sep, CaseInsensitive,
						  (POBJECT *)&ChildDir, NULL);
	if (Status == STATUS_OBJECT_NAME_NOT_FOUND) {
	    RET_ERR(ObCreateObject(OBJECT_TYPE_DIRECTORY, (POBJECT *)&ChildDir, NULL));
	    RET_ERR_EX(ObpDirectoryObjectInsertObject(Directory, ChildDir, Path, Sep),
		       ObDereferenceObject(ChildDir));
	    OBJECT_TO_OBJECT_HEADER(ChildDir)->ParentObject = Directory;
	    ObReferenceObjectByPointer(Directory);
	} else if (!NT_SUCCESS(Status)) {
	    return Status;
	} else if (!ObObjectIsType(ChildDir, OBJECT_TYPE_DIRECTORY)) {
	    return STATUS_OBJECT_TYPE_MISMATCH;
	}
	Path += Sep + 1;
	Directory = ChildDir;
	Sep = ObLocateFirstPathSeparator(Path);
    }

    if (*Path) {
	if (!Sep || Path[Sep] != '\0') {
	    return STATUS_OBJECT_PATH_INVALID;
	}
	return ObpDirectoryObjectInsertObject(Directory, Object, Path, Sep);
    } else {
	return ObpDirectoryObjectInsertObject(Directory, Object,
					      EmptyObjectName, strlen(EmptyObjectName));
    }
}

/*
 * Called when the object manager attempts to insert an object
 * under the object directory
 */
static NTSTATUS ObpDirectoryObjectInsertProc(IN POBJECT Self,
					     IN POBJECT Object,
					     IN PCSTR Name)
{
    ObDbg("Inserting name %s\n", Name);
    POBJECT_DIRECTORY Directory = (POBJECT_DIRECTORY) Self;
    assert(Self != NULL);
    assert(Name != NULL);
    assert(Object != NULL);

    return ObpDirectoryObjectInsertObject(Directory, Object, Name, strlen(Name));
}

VOID ObDirectoryObjectRemoveObject(IN POBJECT Subobject)
{
    POBJECT_HEADER ObjectHeader = OBJECT_TO_OBJECT_HEADER(Subobject);
    POBJECT_DIRECTORY_ENTRY Entry = ObjectHeader->ParentLink;
    assert(Entry != NULL);
    assert(Entry->Object == Subobject);
    RemoveEntryList(&Entry->ChainLink);
    assert(Entry->ObjectName);
    ObpFreePool(Entry->ObjectName);
    ObpFreePool(Entry);
    ObjectHeader->ParentLink = NULL;
}

/*
 * Called when the object manager attempts to remove an object
 * under the object directory
 */
static VOID ObpDirectoryObjectRemoveProc(IN POBJECT Subobject)
{
    ObDirectoryObjectRemoveObject(Subobject);
}

static NTSTATUS ObpDirectoryObjectQueryNameProc(IN POBJECT Self,
						IN POBJECT Object,
						OUT PCHAR Path,
						IN OUT ULONG *BufferLength)
{
    assert(Self);
    assert(Object);
    assert(Path);
    assert(BufferLength);
    POBJECT_HEADER ObjectHeader = OBJECT_TO_OBJECT_HEADER(Object);
    assert(ObjectHeader->ParentObject == Self);
    POBJECT_DIRECTORY_ENTRY Entry = ObjectHeader->ParentLink;
    assert(Entry->Parent == Self);
    ULONG RequiredLength = strlen(Entry->ObjectName) + 1;
    if (*BufferLength < RequiredLength) {
	*BufferLength = RequiredLength;
	return STATUS_BUFFER_TOO_SMALL;
    }
    *BufferLength = RequiredLength;
    RtlCopyMemory(Path, Entry->ObjectName, RequiredLength);
    return STATUS_SUCCESS;
}

/*
 * Called when the object manager attempts to delete the object
 * directory
 */
static VOID ObpDirectoryObjectDeleteProc(IN POBJECT Self)
{
    assert(ObObjectIsType(Self, OBJECT_TYPE_DIRECTORY));
    UNUSED POBJECT_DIRECTORY Directory = (POBJECT_DIRECTORY)Self;
    /* Object directory should be empty at this point. We assert if this
     * has not been maintained. */
    assert(!ObDirectoryGetObjectCount(Directory));
    /* We don't need to free the directory object here since
     * the object manager does that for us */
}

static VOID ObpRemoveEmptySubDirectoryVisitor(IN POBJECT Object,
					      IN OPTIONAL PVOID Context)
{
    if (ObObjectIsType(Object, OBJECT_TYPE_DIRECTORY)) {
	POBJECT_DIRECTORY DirObj = Object;
	ObRemoveEmptySubDirectories(DirObj);
	if (!ObDirectoryGetObjectCount(DirObj)) {
	    ObRemoveObject(DirObj);
	}
    }
}

/* Traverse the directory object and remove all empty subdirectories. */
VOID ObRemoveEmptySubDirectories(IN POBJECT_DIRECTORY DirectoryObject)
{
    ObDirectoryObjectVisitObject(DirectoryObject,
				 ObpRemoveEmptySubDirectoryVisitor, NULL);
}

NTSTATUS ObpInitDirectoryObjectType()
{
    OBJECT_TYPE_INITIALIZER TypeInfo = {
	.CreateProc = ObpDirectoryObjectCreateProc,
	.ParseProc = ObpDirectoryObjectParseProc,
	.OpenProc = IopDirectoryObjectOpenProc,
	.CloseProc = ObpDirectoryObjectCloseProc,
	.InsertProc = ObpDirectoryObjectInsertProc,
	.RemoveProc = ObpDirectoryObjectRemoveProc,
	.QueryNameProc = ObpDirectoryObjectQueryNameProc,
	.DeleteProc = ObpDirectoryObjectDeleteProc,
    };
    return ObCreateObjectType(OBJECT_TYPE_DIRECTORY,
			      "Directory",
			      sizeof(OBJECT_DIRECTORY),
			      TypeInfo);
}

NTSTATUS ObCreateDirectoryEx(IN OPTIONAL POBJECT Parent,
			     IN PCSTR DirectoryPath,
			     IN ULONG Flags,
			     OUT OPTIONAL POBJECT_DIRECTORY *DirObj)
{
    POBJECT_DIRECTORY Directory = NULL;
    RET_ERR(ObCreateObject(OBJECT_TYPE_DIRECTORY, (POBJECT *)&Directory, NULL));
    assert(Directory != NULL);
    RET_ERR_EX(ObInsertObject(Parent, Directory, DirectoryPath, Flags),
	       ObDereferenceObject(Directory));
    if (DirObj) {
	*DirObj = Directory;
    }
    return STATUS_SUCCESS;
}

POBJECT_DIRECTORY ObGetParentDirectory(IN POBJECT Object)
{
    assert(Object);
    POBJECT_HEADER ObjectHeader = OBJECT_TO_OBJECT_HEADER(Object);
    POBJECT_DIRECTORY_ENTRY Entry = ObjectHeader->ParentLink;
    return Entry ? Entry->Parent : NULL;
}

/* Return the number of subobjects in a directory object */
SIZE_T ObDirectoryGetObjectCount(IN POBJECT_DIRECTORY DirObj)
{
    SIZE_T ObjectCount = 0;
    for (int i = 0; i < OBP_DIROBJ_HASH_BUCKETS; i++) {
	ObjectCount += GetListLength(&DirObj->HashBuckets[i]);
    }
    return ObjectCount;
}

VOID ObDirectoryObjectVisitObject(IN POBJECT_DIRECTORY DirObj,
				  IN POB_DIRECTORY_OBJECT_VISITOR Visitor,
				  IN OPTIONAL PVOID Context)
{
    assert(DirObj);
    for (int i = 0; i < OBP_DIROBJ_HASH_BUCKETS; i++) {
        LoopOverList(Entry, &DirObj->HashBuckets[i], OBJECT_DIRECTORY_ENTRY, ChainLink) {
	    Visitor(Entry->Object, Context);
	}
    }
}

NTSTATUS NtCreateDirectoryObject(IN ASYNC_STATE AsyncState,
                                 OUT HANDLE *DirectoryHandle,
                                 IN ACCESS_MASK DesiredAccess,
                                 IN OB_OBJECT_ATTRIBUTES ObjectAttributes)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    POBJECT RootDirectory = NULL;
    NTSTATUS Status = STATUS_NTOS_BUG;
    if (!(ObjectAttributes.ObjectNameBuffer && ObjectAttributes.ObjectNameBuffer[0])) {
	return STATUS_OBJECT_NAME_INVALID;
    }
    if (ObjectAttributes.RootDirectory) {
	RET_ERR(ObReferenceObjectByHandle(Thread, ObjectAttributes.RootDirectory,
					  0, OBJECT_TYPE_ANY, &RootDirectory,
					  NULL));
    }
    POBJECT_DIRECTORY DirObj = NULL;
    IF_ERR_GOTO(out, Status,
		ObCreateDirectoryEx(RootDirectory,
				    ObjectAttributes.ObjectNameBuffer,
				    ObjectAttributes.Attributes & OBJ_CASE_INSENSITIVE,
				    &DirObj));
    assert(DirObj);
    /* Note here ObCreateHandle increases the refcount to two (ObInsertObject does
     * NOT increase refcount of the object), making the object permanent as per
     * NT API semantics. */
    IF_ERR_GOTO(out, Status,
		ObCreateHandle(Thread->Process, DirObj, DesiredAccess,
			       ObjectAttributes.Attributes & (OBJ_INHERIT | OBJ_KERNEL_HANDLE),
			       FALSE, DirectoryHandle, NULL));
    Status = STATUS_SUCCESS;

out:
    if (RootDirectory) {
	ObDereferenceObject(RootDirectory);
    }
    if (!NT_SUCCESS(Status) && DirObj) {
	/* ObRemoveObject is a no-op if DirObj is not inserted. */
	ObRemoveObject(DirObj);
	ObDereferenceObject(DirObj);
    }
    return Status;
}

NTSTATUS NtOpenDirectoryObject(IN ASYNC_STATE State,
                               OUT HANDLE *DirectoryHandle,
                               IN ACCESS_MASK DesiredAccess,
                               IN OB_OBJECT_ATTRIBUTES ObjectAttributes)
{
    NTSTATUS Status = STATUS_NTOS_BUG;

    ASYNC_BEGIN(State, Thread);
    AWAIT(Status, ObOpenObjectByName, State,
	  ObjectAttributes, OBJECT_TYPE_DIRECTORY, DesiredAccess,
	  NULL, DirectoryHandle);
    ASYNC_END(State, Status);
}

NTSTATUS NtQueryDirectoryObject(IN ASYNC_STATE AsyncState,
                                IN HANDLE DirectoryHandle,
                                OUT PCHAR DirectoryInfo,
                                IN ULONG BufferLength,
                                IN BOOLEAN ReturnSingleEntry,
                                IN BOOLEAN RestartScan,
                                IN OUT PULONG ObjectIndex,
                                OUT OPTIONAL ULONG *ReturnLength)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    POBJECT_DIRECTORY Directory = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, DirectoryHandle, DIRECTORY_QUERY,
				      OBJECT_TYPE_DIRECTORY,
				      (PVOID *)&Directory, NULL));

    /* We always need a '\0' even if there is no object under this directory. */
    NTSTATUS Status = STATUS_SUCCESS;
    if (BufferLength < 1) {
	Status = STATUS_BUFFER_TOO_SMALL;
	goto out;
    }

    ULONG TotalLength = 0;
    ULONG CurrentEntry = 0;
    ULONG SkipEntries = RestartScan ? 0 : *ObjectIndex;

    Status = STATUS_NO_MORE_ENTRIES;
    for (ULONG Hash = 0; Hash < OBP_DIROBJ_HASH_BUCKETS; Hash++) {
	LoopOverList(Entry, &Directory->HashBuckets[Hash],
		     OBJECT_DIRECTORY_ENTRY, ChainLink) {
	    /* Start from the specified entry index */
	    if (CurrentEntry++ < SkipEntries) {
		continue;
	    }

	    /* Calculate the length for this entry. */
	    ULONG NameLength = strlen(Entry->ObjectName) + 1;
	    PCSTR TypeName = OBJECT_TO_OBJECT_HEADER(Entry->Object)->Type->Name;
	    ULONG TypeLength = strlen(TypeName) + 1;
	    ULONG Length = NameLength + TypeLength;

	    /* Make sure this entry won't overflow */
	    if (TotalLength + Length + 1 > BufferLength) {
		/* Check if the caller wanted only an entry */
		if (ReturnSingleEntry) {
		    /* Then we'll fail and ask for more buffer */
		    TotalLength += Length + 1;
		    Status = STATUS_BUFFER_TOO_SMALL;
		} else {
		    /* Otherwise, we'll say we're done for now */
		    Status = STATUS_MORE_ENTRIES;
		}

		/* Decrease the entry since we didn't process */
		CurrentEntry--;
		goto done;
	    }

	    /* Now fill in the buffer */
	    RtlCopyMemory(DirectoryInfo, Entry->ObjectName, NameLength);
	    DirectoryInfo += NameLength;
	    RtlCopyMemory(DirectoryInfo, TypeName, TypeLength);
	    DirectoryInfo += TypeLength;
	    Status = STATUS_SUCCESS;
	    TotalLength += Length;

	    /* If the caller only wanted an entry, bail out */
	    if (ReturnSingleEntry)
		goto done;
	}
    }

done:
    /* Write the trailing '\0' to terminate the MULTI_SZ string */
    if (NT_SUCCESS(Status)) {
	TotalLength++;
	*DirectoryInfo = '\0';
    }
    *ObjectIndex = CurrentEntry;
out:
    if (Directory) {
	ObDereferenceObject(Directory);
    }
    if (ReturnLength)
	*ReturnLength = TotalLength;
    return Status;
}
