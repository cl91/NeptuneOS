#include "ei.h"

static LIST_ENTRY EiEventObjectList;

typedef struct _EVENT_OBJ_CREATE_CONTEXT {
    EVENT_TYPE EventType;
} EVENT_OBJ_CREATE_CONTEXT, *PEVENT_OBJ_CREATE_CONTEXT;

static NTSTATUS EiEventObjectCreateProc(IN POBJECT Object,
					IN PVOID CreaCtx)
{
    PEVENT_OBJECT Event = (PEVENT_OBJECT)Object;
    PEVENT_OBJ_CREATE_CONTEXT Ctx = (PEVENT_OBJ_CREATE_CONTEXT)CreaCtx;

    KeInitializeEvent(&Event->Event, Ctx->EventType);
    InsertTailList(&EiEventObjectList, &Event->Link);

    return STATUS_SUCCESS;
}

static NTSTATUS EiEventObjectOpenProc(IN ASYNC_STATE State,
				      IN POBJECT Self,
				      IN PCSTR SubPath,
				      IN ACCESS_MASK DesiredAccess,
				      IN ULONG Attributes,
				      IN POB_OPEN_CONTEXT Context,
				      OUT POBJECT *pOpenedInstance,
				      OUT PCSTR *pRemainingPath)
{
    /* Event objects do not have sub-objects, so return error here */
    if (SubPath[0]) {
	return STATUS_OBJECT_TYPE_MISMATCH;
    }
    ObReferenceObjectByPointer(Self);
    *pOpenedInstance = Self;
    *pRemainingPath = SubPath;
    return STATUS_SUCCESS;
}

static NTSTATUS EiEventObjectCloseProc(IN ASYNC_STATE State,
				       IN POBJECT Self)
{
    /* Do nothing */
    return STATUS_SUCCESS;
}

static VOID EiEventObjectDeleteProc(IN POBJECT Self)
{
    assert(ObObjectIsType(Self, OBJECT_TYPE_EVENT));
    PEVENT_OBJECT Event = (PEVENT_OBJECT)Self;
    KeUninitializeEvent(&Event->Event);
    RemoveEntryList(&Event->Link);
}

static NTSTATUS EiCreateEventType()
{
    OBJECT_TYPE_INITIALIZER TypeInfo = {
	.CreateProc = EiEventObjectCreateProc,
	.ParseProc = NULL,
	.OpenProc = EiEventObjectOpenProc,
	.CloseProc = EiEventObjectCloseProc,
	.InsertProc = NULL,
	.RemoveProc = NULL,
	.QueryNameProc = NULL,
	.DeleteProc = EiEventObjectDeleteProc
    };
    return ObCreateObjectType(OBJECT_TYPE_EVENT,
			      "Event",
			      sizeof(EVENT_OBJECT),
			      TypeInfo);
}

NTSTATUS EiInitEventObject()
{
    InitializeListHead(&EiEventObjectList);
    return EiCreateEventType();
}

NTSTATUS ExCreateEvent(IN PPROCESS Process,
		       IN EVENT_TYPE EventType,
		       IN ACCESS_MASK DesiredAccess,
		       IN ULONG HandleAttributes,
		       OUT PEVENT_OBJECT *EventObject,
		       OUT HANDLE *EventHandle,
		       OUT PHANDLE_TABLE_ENTRY *HandleTableEntry)
{
    *EventObject = NULL;
    *HandleTableEntry = NULL;
    EVENT_OBJ_CREATE_CONTEXT Ctx = {
	.EventType = EventType
    };
    RET_ERR(ObCreateObject(OBJECT_TYPE_EVENT, (POBJECT *)EventObject, &Ctx));
    RET_ERR_EX(ObCreateHandle(Process, *EventObject, DesiredAccess, HandleAttributes,
			      FALSE, EventHandle, HandleTableEntry),
	       {
		   ObDereferenceObject(*EventObject);
		   *EventObject = NULL;
	       });
    return STATUS_SUCCESS;
}

NTSTATUS NtCreateEvent(IN ASYNC_STATE State,
                       OUT HANDLE *EventHandle,
                       IN ACCESS_MASK DesiredAccess,
                       IN OPTIONAL OB_OBJECT_ATTRIBUTES ObjectAttributes,
                       IN EVENT_TYPE EventType,
                       IN BOOLEAN InitialState)
{
    assert(State.AsyncContext);
    PTHREAD Thread = State.AsyncContext->Thread;
    POBJECT RootDirectory = NULL;
    if (ObjectAttributes.RootDirectory) {
	RET_ERR(ObReferenceObjectByHandle(Thread, ObjectAttributes.RootDirectory,
					  0, OBJECT_TYPE_ANY, &RootDirectory,
					  NULL));
    }

    NTSTATUS Status = STATUS_NTOS_BUG;
    PEVENT_OBJECT Event = NULL;
    PHANDLE_TABLE_ENTRY HandleTableEntry = NULL;
    IF_ERR_GOTO(out, Status,
		ExCreateEvent(Thread->Process, EventType, DesiredAccess,
			      ObjectAttributes.Attributes &
			      (OBJ_INHERIT | OBJ_KERNEL_HANDLE), &Event,
			      EventHandle, &HandleTableEntry));
    assert(Event != NULL);

    if (ObjectAttributes.ObjectNameBuffer && ObjectAttributes.ObjectNameBuffer[0]) {
	IF_ERR_GOTO(out, Status, ObInsertObject(RootDirectory, Event,
						ObjectAttributes.ObjectNameBuffer, 0));
    }

    /* Even if the object is inserted into the NT namespace, NT API semantics says that
     * it is still a temporary object. */
    ObMakeTemporaryObject(Event);

    if (InitialState) {
	KeSetEvent(&Event->Event);
    }
    Status = STATUS_SUCCESS;

out:
    if (RootDirectory) {
	ObDereferenceObject(RootDirectory);
    }
    if (!NT_SUCCESS(Status)) {
	if (HandleTableEntry) {
	    ObRemoveHandle(HandleTableEntry);
	}
	ObDereferenceObject(Event);
    }
    return Status;
}

NTSTATUS NtSetEvent(IN ASYNC_STATE State,
                    IN HANDLE EventHandle,
                    OUT OPTIONAL LONG *PreviousState)
{
    assert(State.AsyncContext);
    PTHREAD Thread = State.AsyncContext->Thread;
    PEVENT_OBJECT EventObject = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, EventHandle, EVENT_MODIFY_STATE,
				      OBJECT_TYPE_EVENT, (POBJECT *)&EventObject,
				      NULL));
    assert(EventObject != NULL);
    if (PreviousState) {
	*PreviousState = EventObject->Event.Header.SignalState;
    }
    KeSetEvent(&EventObject->Event);
    ObDereferenceObject(EventObject);
    return STATUS_SUCCESS;
}

NTSTATUS NtResetEvent(IN ASYNC_STATE State,
		      IN HANDLE EventHandle,
		      OUT OPTIONAL LONG *PreviousState)
{
    assert(State.AsyncContext);
    PTHREAD Thread = State.AsyncContext->Thread;
    PEVENT_OBJECT EventObject = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, EventHandle, EVENT_MODIFY_STATE,
				      OBJECT_TYPE_EVENT, (POBJECT *)&EventObject,
				      NULL));
    assert(EventObject != NULL);
    if (PreviousState) {
	*PreviousState = EventObject->Event.Header.SignalState;
    }
    KeResetEvent(&EventObject->Event);
    ObDereferenceObject(EventObject);
    return STATUS_SUCCESS;
}

NTSTATUS NtPulseEvent(IN ASYNC_STATE State,
		      IN HANDLE EventHandle,
		      OUT OPTIONAL LONG *PreviousState)
{
    assert(State.AsyncContext);
    PTHREAD Thread = State.AsyncContext->Thread;
    PEVENT_OBJECT EventObject = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, EventHandle, EVENT_MODIFY_STATE,
				      OBJECT_TYPE_EVENT, (POBJECT *)&EventObject,
				      NULL));
    assert(EventObject != NULL);
    if (PreviousState) {
	*PreviousState = EventObject->Event.Header.SignalState;
    }
    KePulseEvent(&EventObject->Event);
    ObDereferenceObject(EventObject);
    return STATUS_SUCCESS;
}

NTSTATUS NtClearEvent(IN ASYNC_STATE State,
		      IN HANDLE EventHandle)
{
    assert(State.AsyncContext);
    PTHREAD Thread = State.AsyncContext->Thread;
    PEVENT_OBJECT EventObject = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, EventHandle, EVENT_MODIFY_STATE,
				      OBJECT_TYPE_EVENT, (POBJECT *)&EventObject,
				      NULL));
    assert(EventObject != NULL);
    KeResetEvent(&EventObject->Event);
    ObDereferenceObject(EventObject);
    return STATUS_SUCCESS;
}

NTSTATUS NtOpenEvent(IN ASYNC_STATE State,
                     OUT HANDLE *EventHandle,
                     IN ACCESS_MASK DesiredAccess,
                     IN OB_OBJECT_ATTRIBUTES ObjectAttributes)
{
    NTSTATUS Status = STATUS_NTOS_BUG;

    ASYNC_BEGIN(State, Thread);
    assert(Thread->Process != NULL);
    AWAIT(Status, ObOpenObjectByName, State,
	  ObjectAttributes, OBJECT_TYPE_EVENT, DesiredAccess,
	  NULL, EventHandle);
    ASYNC_END(State, Status);
}

NTSTATUS NtQueryEvent(IN ASYNC_STATE State,
		     IN HANDLE EventHandle,
		     IN EVENT_INFORMATION_CLASS EventInformationClass,
		     OUT PVOID EventInformation,
		     IN ULONG EventInformationLength,
		     OUT PULONG ReturnLength)
{
    assert(ReturnLength);
    *ReturnLength = 0;
    if (!EventHandle) {
	return STATUS_INVALID_HANDLE;
    }

    switch (EventInformationClass) {
    case EventBasicInformation:
	if (EventInformationLength < sizeof(EVENT_BASIC_INFORMATION)) {
	    return STATUS_INFO_LENGTH_MISMATCH;
	}
	break;
    default:
	return STATUS_INVALID_INFO_CLASS;
    }

    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    PEVENT_OBJECT Event = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, EventHandle,
				      EVENT_QUERY_STATE, OBJECT_TYPE_EVENT,
				      (POBJECT *)&Event, NULL));

    if (EventInformationClass == EventBasicInformation) {
	PEVENT_BASIC_INFORMATION Info = EventInformation;
	Info->EventType = Event->Event.Header.EventType;
	Info->EventState = Event->Event.Header.SignalState;
	*ReturnLength = sizeof(EVENT_BASIC_INFORMATION);
    } else {
	assert(FALSE);
    }
    ObDereferenceObject(Event);
    return STATUS_SUCCESS;
}

/* If the object is a dispatcher object, return the dispatcher header.
 * Otherwise return NULL. */
static PDISPATCHER_HEADER EiObjectGetDispatcherHeader(POBJECT Object)
{
    switch (ObObjectGetType(Object)) {
    case OBJECT_TYPE_DIRECTORY:
    case OBJECT_TYPE_THREAD:
    case OBJECT_TYPE_SECTION:
    case OBJECT_TYPE_FILE:
    case OBJECT_TYPE_DEVICE:
    case OBJECT_TYPE_DRIVER:
    case OBJECT_TYPE_KEY:
    case OBJECT_TYPE_LPC_PORT:
	/* TODO: These are all dispatcher objects. We should be
	 * able to sleep on them. This is not implemented yet. */
	assert(FALSE);
	return NULL;
    case OBJECT_TYPE_EVENT:
	return &((PEVENT_OBJECT)Object)->Event.Header;
    case OBJECT_TYPE_TIMER:
	return &((PTIMER)Object)->Header;
    case OBJECT_TYPE_PROCESS:
	return &((PPROCESS)Object)->Header;
    case OBJECT_TYPE_SYMBOLIC_LINK:
	/* Symbolic links are not dispatcher objects. */
	return NULL;
    case OBJECT_TYPE_TOKEN:
	/* Token objects are not dispatcher objects. */
	return NULL;
    case OBJECT_TYPE_SYSTEM_ADAPTER:
	/* System adapters are not dispatcher objects. */
	return NULL;
    default:
	/* This should never happen. Either we added a new object
	 * type and forgot to update the cases above, or something
	 * is seriously wrong. */
	assert(FALSE);
	return NULL;
    }
}

NTSTATUS NtWaitForSingleObject(IN ASYNC_STATE State,
                               IN HANDLE ObjectHandle,
                               IN BOOLEAN Alertable,
                               IN OPTIONAL PLARGE_INTEGER TimeOut)
{
    NTSTATUS Status;
    ASYNC_BEGIN(State, Thread, Locals, {
	    POBJECT Object;
	    PDISPATCHER_HEADER DispatcherObject;
	});
    ASYNC_RET_ERR(State, ObReferenceObjectByHandle(Thread, ObjectHandle,
						   SYNCHRONIZE, OBJECT_TYPE_ANY,
						   &Locals->Object, NULL));
    /* We cannot deference the object now because if we did, during the wait below
     * someone else might be able to delete the object. */
    Locals->DispatcherObject = EiObjectGetDispatcherHeader(Locals->Object);
    if (!Locals->DispatcherObject) {
	ObDereferenceObject(Locals->Object);
	ASYNC_RETURN(State, STATUS_OBJECT_TYPE_MISMATCH);
    }

    AWAIT(Status, KeWaitForSingleObject, State,
	  Locals->DispatcherObject, Alertable, TimeOut);
    ObDereferenceObject(Locals->Object);
    ASYNC_END(State, Status);
}

NTSTATUS NtWaitForMultipleObjects(IN ASYNC_STATE State,
				  IN ULONG Count,
				  IN PHANDLE Handles,
				  IN WAIT_TYPE WaitType,
				  IN BOOLEAN Alertable,
				  IN OPTIONAL PLARGE_INTEGER TimeOut)
{
    NTSTATUS Status = STATUS_INVALID_PARAMETER;
    ASYNC_BEGIN(State, Thread, Locals, {
	    POBJECT *Objects;
	    PDISPATCHER_HEADER *DispatcherObjects;
	    ULONG ReferencedCount;
	});
    if (Count == 0 || !Handles || (WaitType != WaitAny && WaitType != WaitAll)) {
	ASYNC_RETURN(State, STATUS_INVALID_PARAMETER);
    }

    Locals->Objects = ExAllocatePoolWithTag(sizeof(POBJECT) * Count,
					   NTOS_EX_TAG);
    if (Locals->Objects == NULL) {
	ASYNC_RETURN(State, STATUS_NO_MEMORY);
    }
    Locals->DispatcherObjects = ExAllocatePoolWithTag(sizeof(PDISPATCHER_HEADER) * Count,
						     NTOS_EX_TAG);
    if (Locals->DispatcherObjects == NULL) {
	ExFreePoolWithTag(Locals->Objects, NTOS_EX_TAG);
	ASYNC_RETURN(State, STATUS_NO_MEMORY);
    }

    Locals->ReferencedCount = 0;
    for (ULONG i = 0; i < Count; i++) {
	Status = ObReferenceObjectByHandle(Thread, Handles[i], SYNCHRONIZE,
					   OBJECT_TYPE_ANY, &Locals->Objects[i],
					   NULL);
	if (!NT_SUCCESS(Status)) {
	    goto out;
	}
	Locals->ReferencedCount++;
	Locals->DispatcherObjects[i] = EiObjectGetDispatcherHeader(Locals->Objects[i]);
	if (Locals->DispatcherObjects[i] == NULL) {
	    Status = STATUS_OBJECT_TYPE_MISMATCH;
	    goto out;
	}
    }

    AWAIT(Status, KeWaitForMultipleObjects, State, Alertable,
	  WaitType, Locals->DispatcherObjects, Count, TimeOut);

out:
    while (Locals->ReferencedCount != 0) {
	ObDereferenceObject(Locals->Objects[--Locals->ReferencedCount]);
    }
    ExFreePoolWithTag(Locals->DispatcherObjects, NTOS_EX_TAG);
    ExFreePoolWithTag(Locals->Objects, NTOS_EX_TAG);
    ASYNC_END(State, Status);
}

NTSTATUS NtSignalAndWaitForSingleObject(IN ASYNC_STATE State,
					IN HANDLE SignalObject,
					IN HANDLE WaitObject,
					IN BOOLEAN Alertable,
					IN OPTIONAL PLARGE_INTEGER Timeout)
{
    UNIMPLEMENTED;
}
