#include "obp.h"

FORCEINLINE VOID ObpReferenceObjectHeader(IN POBJECT_HEADER ObjectHeader)
{
    ObjectHeader->RefCount++;
}

VOID ObReferenceObjectByPointer(IN POBJECT Object)
{
    ObpReferenceObjectHeader(OBJECT_TO_OBJECT_HEADER(Object));
}

static NTSTATUS ObpLookupObjectHandle(IN PPROCESS Process,
				      IN HANDLE Handle,
				      OUT POBJECT *pObject,
				      OUT OPTIONAL PHANDLE_TABLE_ENTRY *pEntry)
{
    assert(Process != NULL);
    assert(Handle != NULL);
    assert(pObject != NULL);
    PAVL_NODE Node = AvlTreeFindNode(&Process->HandleTable.Tree, (MWORD) Handle);
    if (Node == NULL) {
	return STATUS_INVALID_HANDLE;
    }
    PHANDLE_TABLE_ENTRY Entry = CONTAINING_RECORD(Node, HANDLE_TABLE_ENTRY, AvlNode);
    *pObject = Entry->Object;
    if (pEntry) {
	*pEntry = Entry;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ObpLookupObjectHandleWithType(IN PPROCESS Process,
					      IN HANDLE Handle,
					      IN OBJECT_TYPE_ENUM Type,
					      OUT POBJECT *pObject,
					      OUT OPTIONAL PHANDLE_TABLE_ENTRY *pEntry)
{
    assert(pObject != NULL);
    POBJECT Object = NULL;
    PHANDLE_TABLE_ENTRY Entry = NULL;
    RET_ERR(ObpLookupObjectHandle(Process, Handle, &Object, &Entry));
    assert(Object != NULL);
    POBJECT_HEADER ObjectHeader = OBJECT_TO_OBJECT_HEADER(Object);
    assert(ObjectHeader->Type != NULL);
    if (Type == OBJECT_TYPE_ANY || Type == ObjectHeader->Type->Index) {
	*pObject = Object;
	if (pEntry) {
	    *pEntry = Entry;
	}
	return STATUS_SUCCESS;
    }
    ObDbg("Object handle %p (process %s) lookup type mismatch: "
	  "expected mask 0x%x found type %d\n",
	  Handle, KEDBG_PROCESS_TO_FILENAME(Process),
	  Type, ObjectHeader->Type->Index);
    return STATUS_OBJECT_TYPE_MISMATCH;
}

static NTSTATUS ObpAllocateHandle(IN PPROCESS Process,
				  OUT PHANDLE_TABLE_ENTRY *pEntry,
				  OUT PAVL_NODE *Parent)
{
    ObpAllocatePool(Entry, HANDLE_TABLE_ENTRY);
    /* Check if we have enough unused handle slot at the end of the
     * handle table. If not, find an unused handle slot in the middle
     * of the handle table. */
    PAVL_NODE Last = AvlGetLastNode(&Process->HandleTable.Tree);
    if (!Last) {
	Entry->AvlNode.Key = HANDLE_VALUE_INC;
	*pEntry = Entry;
	*Parent = NULL;
	return STATUS_SUCCESS;
    }
    ULONG64 Key = Last->Key + HANDLE_VALUE_INC;
    if ((MWORD)Key < (MWORD)Last->Key) {
	/* Handle value has overflown. Find an unused handle slot instead. */
	PAVL_NODE Node = AvlGetFirstNode(&Process->HandleTable.Tree);
	assert(Node);
	assert(IS_ALIGNED_BY(Node->Key, HANDLE_VALUE_INC));
	/* If there is an unused handle before the first node, insert it there. */
	if (Node->Key > HANDLE_VALUE_INC) {
	    Entry->AvlNode.Key = Node->Key - HANDLE_VALUE_INC;
	    *pEntry = Entry;
	    *Parent = Node;
	    return STATUS_SUCCESS;
	}
	/* Otherwise, loop until we found an unused handle. */
	PAVL_NODE Next = AvlGetNextNode(Node);
	while (Next && (Next->Key - Node->Key) <= HANDLE_VALUE_INC) {
	    Node = Next;
	    Next = AvlGetNextNode(Node);
	}
	if (!Next) {
	    *pEntry = NULL;
	    *Parent = NULL;
	    ObpFreePool(Entry);
	    return STATUS_INSUFFICIENT_RESOURCES;
	}
	/* If the right child of Node is empty, insert there. Otherwise
	 * insert as the left child of Next. */
	*pEntry = Entry;
	if (!Node->RightChild) {
	    Entry->AvlNode.Key = Node->Key + HANDLE_VALUE_INC;
	    *Parent = Node;
	} else {
	    Entry->AvlNode.Key = Next->Key - HANDLE_VALUE_INC;
	    assert(!Next->LeftChild);
	    *Parent = Next;
	}
	return STATUS_SUCCESS;
    } else {
	Entry->AvlNode.Key = Key;
	*pEntry = Entry;
	*Parent = Last;
	return STATUS_SUCCESS;
    }
}

static VOID ObpInsertHandle(IN PPROCESS Process,
			    IN POBJECT Object,
			    IN ACCESS_MASK GrantedAccess,
			    IN ULONG HandleAttributes,
			    IN BOOLEAN ObjectOpened,
			    IN PHANDLE_TABLE_ENTRY Entry,
			    IN PAVL_NODE Parent,
			    OUT HANDLE *pHandle)
{
    assert(Entry);
    assert(Entry->AvlNode.Key);
    assert(Entry->AvlNode.Key == (MWORD)Entry->AvlNode.Key);
    POBJECT_HEADER Header = OBJECT_TO_OBJECT_HEADER(Object);
    Entry->Object = Object;
    Entry->Process = Process;
    Entry->GrantedAccess = GrantedAccess;
    Entry->HandleAttributes = HandleAttributes;
    Entry->InvokeClose = ObjectOpened;
    Entry->ProtectFromClose = FALSE;
    InsertTailList(&Header->HandleEntryList, &Entry->HandleEntryLink);
    AvlTreeInsertNode(&Process->HandleTable.Tree, Parent, &Entry->AvlNode);
    /* Increase the reference count since we now exposing it to client space */
    ObReferenceObjectByPointer(Object);
    *pHandle = (HANDLE)Entry->AvlNode.Key;
}

static ACCESS_MASK ObpMapGenericAccess(IN OBJECT_TYPE_ENUM Type,
					IN ACCESS_MASK DesiredAccess)
{
    ACCESS_MASK GenericRead = 0;
    ACCESS_MASK GenericWrite = 0;
    ACCESS_MASK GenericExecute = 0;
    ACCESS_MASK GenericAll = 0;

    switch (Type) {
    case OBJECT_TYPE_DIRECTORY:
	GenericRead = STANDARD_RIGHTS_READ | DIRECTORY_QUERY | DIRECTORY_TRAVERSE;
	GenericWrite = STANDARD_RIGHTS_WRITE | DIRECTORY_CREATE_SUBDIRECTORY |
	    DIRECTORY_CREATE_OBJECT;
	GenericExecute = STANDARD_RIGHTS_EXECUTE | DIRECTORY_QUERY | DIRECTORY_TRAVERSE;
	GenericAll = DIRECTORY_ALL_ACCESS;
	break;
    case OBJECT_TYPE_SYMBOLIC_LINK:
	GenericRead = STANDARD_RIGHTS_READ | SYMBOLIC_LINK_QUERY;
	GenericWrite = STANDARD_RIGHTS_WRITE;
	GenericExecute = STANDARD_RIGHTS_EXECUTE | SYMBOLIC_LINK_QUERY;
	GenericAll = SYMBOLIC_LINK_ALL_ACCESS;
	break;
    case OBJECT_TYPE_THREAD:
	GenericRead = STANDARD_RIGHTS_READ | THREAD_GET_CONTEXT |
	    THREAD_QUERY_INFORMATION;
	GenericWrite = STANDARD_RIGHTS_WRITE | THREAD_TERMINATE |
	    THREAD_SUSPEND_RESUME | THREAD_ALERT | THREAD_SET_INFORMATION |
	    THREAD_SET_CONTEXT | THREAD_SET_LIMITED_INFORMATION;
	GenericExecute = STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE |
	    THREAD_QUERY_LIMITED_INFORMATION;
	GenericAll = THREAD_ALL_ACCESS;
	break;
    case OBJECT_TYPE_PROCESS:
	GenericRead = STANDARD_RIGHTS_READ | PROCESS_QUERY_INFORMATION |
	    PROCESS_VM_READ;
	GenericWrite = STANDARD_RIGHTS_WRITE | PROCESS_CREATE_PROCESS |
	    PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
	    PROCESS_DUP_HANDLE | PROCESS_TERMINATE | PROCESS_SET_QUOTA |
	    PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME;
	GenericExecute = STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE;
	GenericAll = PROCESS_ALL_ACCESS;
	break;
    case OBJECT_TYPE_SECTION:
	GenericRead = STANDARD_RIGHTS_READ | SECTION_MAP_READ | SECTION_QUERY;
	GenericWrite = STANDARD_RIGHTS_WRITE | SECTION_MAP_WRITE;
	GenericExecute = STANDARD_RIGHTS_EXECUTE | SECTION_MAP_EXECUTE;
	GenericAll = SECTION_ALL_ACCESS;
	break;
    case OBJECT_TYPE_FILE:
    case OBJECT_TYPE_DEVICE:
    case OBJECT_TYPE_DRIVER:
	GenericRead = FILE_GENERIC_READ;
	GenericWrite = FILE_GENERIC_WRITE;
	GenericExecute = FILE_GENERIC_EXECUTE;
	GenericAll = FILE_ALL_ACCESS;
	break;
    case OBJECT_TYPE_TIMER:
	GenericRead = STANDARD_RIGHTS_READ | TIMER_QUERY_STATE;
	GenericWrite = STANDARD_RIGHTS_WRITE | TIMER_MODIFY_STATE;
	GenericExecute = STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE;
	GenericAll = TIMER_ALL_ACCESS;
	break;
    case OBJECT_TYPE_KEY:
	GenericRead = KEY_READ;
	GenericWrite = KEY_WRITE;
	GenericExecute = KEY_EXECUTE;
	GenericAll = KEY_ALL_ACCESS;
	break;
    case OBJECT_TYPE_EVENT:
	GenericRead = STANDARD_RIGHTS_READ | EVENT_QUERY_STATE;
	GenericWrite = STANDARD_RIGHTS_WRITE | EVENT_MODIFY_STATE;
	GenericExecute = STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE;
	GenericAll = EVENT_ALL_ACCESS;
	break;
    case OBJECT_TYPE_LPC_PORT:
	GenericRead = READ_CONTROL | PORT_CONNECT;
	GenericWrite = DELETE | PORT_CONNECT;
	GenericAll = PORT_ALL_ACCESS;
	break;
    case OBJECT_TYPE_TOKEN:
	GenericRead = TOKEN_READ;
	GenericWrite = TOKEN_WRITE;
	GenericExecute = TOKEN_EXECUTE;
	GenericAll = TOKEN_ALL_ACCESS;
	break;
    default:
	return DesiredAccess;
    }

    if (DesiredAccess & MAXIMUM_ALLOWED) {
	return GenericAll;
    }
    if (DesiredAccess & GENERIC_READ) {
	DesiredAccess |= GenericRead;
    }
    if (DesiredAccess & GENERIC_WRITE) {
	DesiredAccess |= GenericWrite;
    }
    if (DesiredAccess & GENERIC_EXECUTE) {
	DesiredAccess |= GenericExecute;
    }
    if (DesiredAccess & GENERIC_ALL) {
	DesiredAccess |= GenericAll;
    }
    return DesiredAccess & ~(GENERIC_READ | GENERIC_WRITE |
			     GENERIC_EXECUTE | GENERIC_ALL);
}

/*
 * Create a client handle for the given object.
 */
NTSTATUS ObCreateHandle(IN PPROCESS Process,
			IN POBJECT Object,
			IN ACCESS_MASK DesiredAccess,
			IN ULONG HandleAttributes,
			IN BOOLEAN ObjectOpened,
			OUT HANDLE *pHandle,
			OUT OPTIONAL PHANDLE_TABLE_ENTRY *pEntry)
{
    assert(Process != NULL);
    assert(Object != NULL);
    assert(pHandle != NULL);
    PHANDLE_TABLE_ENTRY Entry = NULL;
    PAVL_NODE Parent = NULL;
    RET_ERR(ObpAllocateHandle(Process, &Entry, &Parent));
    DesiredAccess = ObpMapGenericAccess(ObObjectGetType(Object), DesiredAccess);
    ObpInsertHandle(Process, Object, DesiredAccess, HandleAttributes,
		    ObjectOpened, Entry, Parent, pHandle);
    if (pEntry) {
	*pEntry = Entry;
    }
    return STATUS_SUCCESS;
}

/*
 * Remove the handle table entry from the process and free the handle table entry.
 * This routine basically un-does what ObCreateHandle did.
 */
VOID ObRemoveHandle(IN PHANDLE_TABLE_ENTRY Entry)
{
    assert(Entry->Process);
    AvlTreeRemoveNode(&Entry->Process->HandleTable.Tree, &Entry->AvlNode);
    RemoveEntryList(&Entry->HandleEntryLink);
    /* If the handle was created during an open, decrease the object refcount
     * because the open routine increased it. */
    if (Entry->InvokeClose) {
	assert(ObGetObjectRefCount(Entry->Object) >= 2);
	ObDereferenceObject(Entry->Object);
    }
    /* Decrease the object refcount because ObCreateHandle increased it. */
    assert(ObGetObjectRefCount(Entry->Object) >= 1);
    ObDereferenceObject(Entry->Object);
    ObpFreePool(Entry);
}

static VOID ObpCountProcessHandles(IN PAVL_NODE Node,
				   IN PVOID Context)
{
    PULONG Count = Context;
    ++*Count;
}

ULONG ObGetProcessHandleCount(IN PPROCESS Process)
{
    ULONG Count = 0;
    AvlVisitTreeLinear(&Process->HandleTable.Tree, ObpCountProcessHandles, &Count);
    return Count;
}

/*
 * Search the object manager namespace for the specified Path with the
 * given type (or OBJECT_TYPE_ANY), returning the pointer to the object body.
 */
NTSTATUS ObReferenceObjectByName(IN PCSTR Path,
				 IN OBJECT_TYPE_ENUM Type,
				 IN POBJECT RootDirectory,
				 IN BOOLEAN CaseInsensitive,
				 OUT POBJECT *pObject)
{
    assert(pObject != NULL);
    POBJECT Object = NULL;
    NTSTATUS Status = ObParseObjectByName(RootDirectory, Path,
					  CaseInsensitive, &Object);
    if (!NT_SUCCESS(Status)) {
	ObDbg("Object look up failed for %s. Status = 0x%x\n", Path, Status);
	return Status;
    }
    POBJECT_HEADER ObjectHeader = OBJECT_TO_OBJECT_HEADER(Object);
    assert(ObjectHeader->Type != NULL);
    if (Type == OBJECT_TYPE_ANY || Type == ObjectHeader->Type->Index) {
	ObReferenceObjectByPointer(Object);
	*pObject = Object;
	return STATUS_SUCCESS;
    }
    ObDbg("Object path %s lookup type mismatch: expected type 0x%x found type %d\n",
	  Path, Type, ObjectHeader->Type->Index);
    return STATUS_OBJECT_TYPE_MISMATCH;
}

static inline BOOLEAN ObpHandleGrantsAccess(IN PHANDLE_TABLE_ENTRY Entry,
					     IN ACCESS_MASK DesiredAccess)
{
    if (DesiredAccess == 0) {
	return TRUE;
    }
    ACCESS_MASK RequiredAccess = DesiredAccess & ~MAXIMUM_ALLOWED;
    if (DesiredAccess & MAXIMUM_ALLOWED) {
	return Entry->GrantedAccess != 0 &&
	    ((Entry->GrantedAccess & RequiredAccess) == RequiredAccess);
    }
    return (Entry->GrantedAccess & RequiredAccess) == RequiredAccess;
}

NTSTATUS ObReferenceObjectByHandle(IN PTHREAD Thread,
				   IN HANDLE Handle,
				   IN ACCESS_MASK DesiredAccess,
				   IN OBJECT_TYPE_ENUM Type,
				   OUT POBJECT *pObject,
				   OUT OPTIONAL PACCESS_MASK GrantedAccess)
{
    assert(Thread != NULL);
    assert(pObject != NULL);
    if (GrantedAccess != NULL) {
	*GrantedAccess = 0;
    }
    if (Handle == NULL) {
	return STATUS_INVALID_HANDLE;
    }
    if (Handle == NtCurrentProcess() && (Type == OBJECT_TYPE_ANY || Type == OBJECT_TYPE_PROCESS)) {
	*pObject = Thread->Process;
    } else if (Handle == NtCurrentThread() && (Type == OBJECT_TYPE_ANY || Type == OBJECT_TYPE_THREAD)) {
	*pObject = Thread;
    } else {
	PHANDLE_TABLE_ENTRY Entry = NULL;
	RET_ERR(ObpLookupObjectHandleWithType(Thread->Process, Handle, Type,
					      pObject, &Entry));
	DesiredAccess = ObpMapGenericAccess(ObObjectGetType(*pObject), DesiredAccess);
	if (!ObpHandleGrantsAccess(Entry, DesiredAccess)) {
	    *pObject = NULL;
	    return STATUS_ACCESS_DENIED;
	}
	if (GrantedAccess != NULL) {
	    *GrantedAccess = Entry->GrantedAccess;
	}
    }
    ObReferenceObjectByPointer(*pObject);
    return STATUS_SUCCESS;
}

/* Remove the object from its parent object (if it exists). */
VOID ObRemoveObject(IN POBJECT Object)
{
    POBJECT_HEADER ObjectHeader = OBJECT_TO_OBJECT_HEADER(Object);
    if (ObjectHeader->ParentObject) {
	ObDbg("Removing object %p (parent %p)\n", Object, ObjectHeader->ParentObject);
	POBJECT_HEADER ParentHeader = OBJECT_TO_OBJECT_HEADER(ObjectHeader->ParentObject);
	assert(ParentHeader);
	assert(ParentHeader->Type);
	OBJECT_REMOVE_METHOD RemoveProc = ParentHeader->Type->TypeInfo.RemoveProc;
	assert(RemoveProc);
	if (RemoveProc) {
	    RemoveProc(Object);
	}
	/* The remove procedure should clear the ParentLink member of the object header. */
	assert(!ObjectHeader->ParentLink);
	/* Dereference the parent object whose refcount we increased in ObInsertObject. */
	ObDereferenceObject(ObjectHeader->ParentObject);
	ObjectHeader->ParentObject = NULL;
    }
}

static VOID ObpDeleteObject(IN POBJECT_HEADER ObjectHeader)
{
    assert(ObjectHeader != NULL);
    assert(ObjectHeader->Type != NULL);
    assert(IsListEmpty(&ObjectHeader->HandleEntryList));

    POBJECT Object = OBJECT_HEADER_TO_OBJECT(ObjectHeader);
    ObDbg("Deleting object %p (type %s)\n", Object,
	  Object ? ObjectHeader->Type->Name : "UNKNOWN-TYPE");
    ObRemoveObject(Object);
    if (ObjectHeader->Type->TypeInfo.DeleteProc != NULL) {
	ObjectHeader->Type->TypeInfo.DeleteProc(Object);
    }
    if (ObjectHeader->SecurityDescriptor != NULL) {
	ExFreePoolWithTag(ObjectHeader->SecurityDescriptor, OB_SECURITY_TAG);
    }
    RemoveEntryList(&ObjectHeader->ObjectLink);
    ObpFreePool(ObjectHeader);
}

VOID ObDereferenceObject(IN POBJECT Object)
{
    assert(Object != NULL);
    POBJECT_HEADER ObjectHeader = OBJECT_TO_OBJECT_HEADER(Object);
    assert(ObjectHeader != NULL);
    /* Refcount should never be zero at the time of calling ObDereferenceObject. */
    assert(ObjectHeader->RefCount > 0);

    ObjectHeader->RefCount--;
    /* Handle count should never be larger than refcount, even after dereferencing. */
    assert(ObGetObjectHandleCount(Object) <= ObjectHeader->RefCount);

    if (ObjectHeader->RefCount <= 0) {
	ObpDeleteObject(ObjectHeader);
    }
}

NTSTATUS ObCloseHandle(IN ASYNC_STATE State,
		       IN PPROCESS Process,
		       IN HANDLE Handle,
		       IN BOOLEAN ProcessTerminating)
{

    NTSTATUS Status = STATUS_NTOS_BUG;

    ASYNC_BEGIN(State, Thread, Locals, {
	    POBJECT Object;
	    PHANDLE_TABLE_ENTRY Entry;
	});

    ObDbg("Closing handle %p for process %s\n", Handle, KEDBG_PROCESS_TO_FILENAME(Process));
    if (!Handle) {
	ASYNC_RETURN(State, STATUS_SUCCESS);
    }
    IF_ERR_GOTO(out, Status, ObpLookupObjectHandle(Process, Handle,
						   &Locals->Object, &Locals->Entry));
    assert(Locals->Object);
    assert(Locals->Entry);
    assert(Locals->Object == Locals->Entry->Object);
    assert(Locals->Entry->Process == Process);
    /* Handle count should always be smaller than or equal to refcount. */
    assert(ObGetObjectHandleCount(Locals->Object)
           <= OBJECT_TO_OBJECT_HEADER(Locals->Object)->RefCount);
    if (Locals->Entry->ProtectFromClose && !ProcessTerminating) {
	Status = STATUS_HANDLE_NOT_CLOSABLE;
	goto out;
    }
    /* Invoke the close procedure if we are closing a handle that was
     * created as a result of an open. */
    AWAIT_IF(Locals->Entry->InvokeClose &&
	     OBJECT_TO_OBJECT_HEADER(Locals->Object)->Type->TypeInfo.CloseProc, Status,
	     OBJECT_TO_OBJECT_HEADER(Locals->Object)->Type->TypeInfo.CloseProc,
	     State, Locals->Object);
    ObRemoveHandle(Locals->Entry);
    if (Status != STATUS_ASYNC_CANCELED) {
	Status = STATUS_SUCCESS;
    }
out:
    ASYNC_END(State, Status);
}

NTSTATUS NtClose(IN ASYNC_STATE State,
		 IN HANDLE Handle)
{
    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    return ObCloseHandle(State, Thread->Process, Handle, FALSE);
}

NTSTATUS NtDuplicateObject(IN ASYNC_STATE State,
                           IN HANDLE SourceProcessHandle,
                           IN HANDLE SourceHandle,
                           IN HANDLE TargetProcessHandle,
                           OUT HANDLE *TargetHandle,
                           IN ACCESS_MASK DesiredAccess,
                           IN ULONG HandleAttributes,
                           IN ULONG Options)
{
    NTSTATUS Status = STATUS_NTOS_BUG;

    ASYNC_BEGIN(State, Thread, Locals, {
	    PPROCESS SourceProcess;
	    PPROCESS TargetProcess;
	    POBJECT Object;
	    PHANDLE_TABLE_ENTRY SourceEntry;
	    BOOLEAN TargetProcessReferenced;
	});

    assert(Thread != NULL);
    if (Options & ~(DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS)) {
	Status = STATUS_INVALID_PARAMETER;
	goto out;
    }
    IF_ERR_GOTO(out, Status,
		ObReferenceObjectByHandle(Thread, SourceProcessHandle,
					  PROCESS_DUP_HANDLE, OBJECT_TYPE_PROCESS,
					  (POBJECT *)&Locals->SourceProcess, NULL));
    if (TargetProcessHandle) {
	IF_ERR_GOTO(out, Status,
		    ObReferenceObjectByHandle(Thread, TargetProcessHandle,
					      PROCESS_DUP_HANDLE, OBJECT_TYPE_PROCESS,
					      (POBJECT *)&Locals->TargetProcess, NULL));
	Locals->TargetProcessReferenced = TRUE;
    } else {
	Locals->TargetProcess = Locals->SourceProcess;
	Locals->TargetProcessReferenced = FALSE;
    }

    IF_ERR_GOTO(out, Status,
		ObpLookupObjectHandle(Locals->SourceProcess, SourceHandle,
				      &Locals->Object, &Locals->SourceEntry));
    if (Options & DUPLICATE_SAME_ACCESS) {
	DesiredAccess = Locals->SourceEntry->GrantedAccess;
    }
    if (TargetHandle) {
	IF_ERR_GOTO(out, Status,
		    ObCreateHandle(Locals->TargetProcess, Locals->Object,
				   DesiredAccess, HandleAttributes & OBJ_INHERIT,
				   FALSE, TargetHandle, NULL));
    }
    AWAIT_IF(Options & DUPLICATE_CLOSE_SOURCE, Status, ObCloseHandle, State,
	     Locals->SourceProcess, SourceHandle, FALSE);
    if ((Options & DUPLICATE_CLOSE_SOURCE) && !NT_SUCCESS(Status)) {
	goto out;
    }
    Status = STATUS_SUCCESS;

out:
    if (Locals->TargetProcessReferenced) {
	ObDereferenceObject(Locals->TargetProcess);
    }
    if (Locals->SourceProcess) {
	ObDereferenceObject(Locals->SourceProcess);
    }
    ASYNC_END(State, Status);
}


NTSTATUS NtMakeTemporaryObject(IN ASYNC_STATE AsyncState,
                               IN HANDLE ObjectHandle)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    POBJECT Object = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, ObjectHandle,
				      DELETE, OBJECT_TYPE_ANY, &Object, NULL));
    assert(Object);
    ObMakeTemporaryObject(Object);
    ObDereferenceObject(Object);
    return STATUS_SUCCESS;
}

NTSTATUS NtMakePermanentObject(IN ASYNC_STATE AsyncState,
                               IN HANDLE ObjectHandle)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    POBJECT Object = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, ObjectHandle,
				      0, OBJECT_TYPE_ANY, &Object, NULL));
    assert(Object);
    ObMakePermanentObject(Object);
    ObDereferenceObject(Object);
    return STATUS_SUCCESS;
}

VOID ObDbgDumpObjectHandles(IN POBJECT Object,
			    IN ULONG Indentation)
{
    if (!Object) {
	return;
    }
    POBJECT_HEADER Header = OBJECT_TO_OBJECT_HEADER(Object);
    if (IsListEmpty(&Header->HandleEntryList)) {
	RtlDbgPrintIndentation(Indentation);
	DbgPrint("No open handle for object %p\n", Object);
	return;
    }
    RtlDbgPrintIndentation(Indentation);
    DbgPrint("Open handles of object %p\n", Object);
    LoopOverList(Entry, &Header->HandleEntryList, HANDLE_TABLE_ENTRY, HandleEntryLink) {
	RtlDbgPrintIndentation(Indentation);
	DbgPrint("  Process %p (%s) Handle 0x%llx InvokeClose %d\n", Entry->Process,
		 KEDBG_PROCESS_TO_FILENAME(Entry->Process), Entry->AvlNode.Key,
		 Entry->InvokeClose);
    }
}
