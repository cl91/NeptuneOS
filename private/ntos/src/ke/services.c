#include "ki.h"

#ifdef _M_IX86
#define REDZONE_SIZE	(0)
#elif defined(_M_AMD64)
/* The SysV ABI on AMD64 mandates a 128-byte redzone (MSVC does not). */
#define REDZONE_SIZE	(128)
#elif defined(_M_ARM64)
/* The MSVC ABI on ARM64 requires a 16-byte redzone (SysV does not). */
#define REDZONE_SIZE	(16)
#else
#error "Unsupported architecture"
#endif

#if REDZONE_SIZE & (GCC_STACK_ALIGNMENT - 1)
#error "REDZONE_SIZE must be aligned by GCC_STACK_ALIGNMENT"
#endif

IPC_ENDPOINT KiExecutiveServiceEndpoint;
NOTIFICATION KiExecutiveServiceNotification;
LIST_ENTRY KiReadyThreadList;

/* If the thread is in the ready list, remove it so the system service
 * loop will not try to resume the thread. */
VOID KeRemoveThreadFromReadyList(IN PTHREAD Thread)
{
    LoopOverList(Entry, &KiReadyThreadList, THREAD, ReadyListLink) {
	if (Entry == Thread) {
	    RemoveEntryList(&Thread->ReadyListLink);
	    break;
	}
    }
}

NTSTATUS KeCreateEndpointEx(IN PIPC_ENDPOINT Endpoint,
			    IN PCNODE CSpace)
{
    PUNTYPED Untyped = NULL;
    RET_ERR(MmRequestUntyped(seL4_EndpointBits, &Untyped));
    assert(Untyped != NULL);
    KeInitializeIpcEndpoint(Endpoint, CSpace, 0, 0);
    RET_ERR_EX(MmRetypeIntoObject(Untyped, seL4_EndpointObject, seL4_EndpointBits,
				  &Endpoint->TreeNode),
	       {
		   MmReleaseUntyped(Untyped);
		   KeUninitializeIpcEndpoint(Endpoint);
	       });
    assert(Endpoint->TreeNode.Cap != 0);
    return STATUS_SUCCESS;
}

/*
 * This destroys the endpoint object but does not free the pool memory.
 *
 * IMPORTANT: The endpoint being destroyed cannot have any derived cap.
 */
VOID KeDestroyEndpoint(IN PIPC_ENDPOINT Endpoint)
{
    assert(Endpoint != NULL);
    assert(!MmCapTreeNodeHasChildren(&Endpoint->TreeNode));
    /* Detach the cap node from the cap derivation tree and it CNode and
     * release its parent untyped (if any) */
    MmCapTreeDeleteNode(&Endpoint->TreeNode);
}

NTSTATUS KiBindNotificationToThread(IN MWORD ThreadCap,
				    IN MWORD NotificationCap)
{
    assert(ThreadCap != 0);
    int Error = seL4_TCB_BindNotification(ThreadCap, NotificationCap);

    if (Error != 0) {
	DbgTrace("seL4_TCB_BindNotification(0x%zx, 0x%zx) failed with error %d\n",
		 ThreadCap, NotificationCap, Error);
	return SEL4_ERROR(Error);
    }

    return STATUS_SUCCESS;
}

/*
 * Create the IPC endpoint for the system services. This IPC endpoint
 * is then badged via seL4_CNode_Mint and handed to NT clients. Next,
 * create the system service notification and bind it to the root task.
 * Finally, initialize the ready thread list.
 */
NTSTATUS KiInitExecutiveServices()
{
    RET_ERR(KeCreateEndpoint(&KiExecutiveServiceEndpoint));
    RET_ERR(KeCreateNotification(&KiExecutiveServiceNotification));
    RET_ERR(KiBindNotificationToThread(NTOS_TCB_CAP,
				       KiExecutiveServiceNotification.TreeNode.Cap));
    InitializeListHead(&KiReadyThreadList);
    return STATUS_SUCCESS;
}

/*
 * If the reply endpoint cap has not been reserved, reserves the reply cap
 * in the NTOS Executive CSpace and creates an IPC endpoint derived from
 * the Executive service endpoint with the given IPC badge. Otherwise, just
 * create the service endpoint.
 *
 * Note that since all service types share the same reply type (and are
 * derived from the same master endpoint in the NTOS Executive CSpace), we
 * only need to reserve one reply endpoint for each thread.
 *
 * The IPC endpoint cap is created in the specified CSpace.
 */
static NTSTATUS KiEnableClientServiceEndpoint(IN PIPC_ENDPOINT ReplyEndpoint,
					      OUT PIPC_ENDPOINT *pServiceEndpoint,
					      IN PCNODE CSpace,
					      IN MWORD IPCBadge)
{
    assert(ReplyEndpoint != NULL);
    assert(pServiceEndpoint != NULL);
    assert(CSpace != NULL);

    MWORD ReplyCap = 0;
    extern CNODE MiNtosCNode;
    if (ReplyEndpoint->TreeNode.Cap == 0) {
	RET_ERR(MmAllocateCap(&MiNtosCNode, &ReplyCap));
	assert(ReplyCap != 0);
	KeInitializeIpcEndpoint(ReplyEndpoint, &MiNtosCNode, ReplyCap, 0);
    }

    KiAllocatePool(ServiceEndpoint, IPC_ENDPOINT);
    RET_ERR_EX(KeDeriveEndpoint(ServiceEndpoint, CSpace,
				&KiExecutiveServiceEndpoint,
				ENDPOINT_RIGHTS_SEND_GRANTREPLY,
				IPCBadge),
	       {
		   KiFreePool(ServiceEndpoint);
		   KeDestroyEndpoint(ReplyEndpoint);
	       });

    *pServiceEndpoint = ServiceEndpoint;
    return STATUS_SUCCESS;
}

static NTSTATUS KiEnableThreadServiceEndpoint(IN PTHREAD Thread,
					      IN SERVICE_TYPE ServiceType)
{
    assert(Thread != NULL);
    assert(Thread->Process != NULL);
    assert(Thread->CSpace != NULL);
    assert(ServiceType < NUM_SERVICE_TYPES);
    assert(!SERVICE_TYPE_IS_NOTIFICATION(ServiceType));
    assert(ServiceType != SERVICE_TYPE_SYSTEM_THREAD_FAULT_HANDLER);

    MWORD IPCBadge = OBJECT_TO_GLOBAL_HANDLE(Thread) | ServiceType;
    PIPC_ENDPOINT ServiceEndpoint = NULL;
    RET_ERR(KiEnableClientServiceEndpoint(&Thread->ReplyEndpoint,
					  &ServiceEndpoint,
					  Thread->CSpace,
					  IPCBadge));
    assert(ServiceEndpoint != NULL);

    if (ServiceType == SERVICE_TYPE_SYSTEM_SERVICE) {
	Thread->SystemServiceEndpoint = ServiceEndpoint;
	Thread->InitInfo.SystemServiceCap =
	    PsThreadCNodeIndexToGuardedCap(ServiceEndpoint->TreeNode.Cap, 0, Thread);
    } else if (ServiceType == SERVICE_TYPE_WDM_SERVICE) {
	Thread->WdmServiceEndpoint = ServiceEndpoint;
	Thread->InitInfo.WdmServiceCap =
	    PsThreadCNodeIndexToGuardedCap(ServiceEndpoint->TreeNode.Cap, 0, Thread);
    } else {
	/* Note the endpoint cap for the fault handler of a client thread is also
	 * in the CSpace of the client thread. When configuring the thread TCB, we
	 * will need to convert the raw index into the CNode into a guarded cap ptr. */
	assert(ServiceType == SERVICE_TYPE_FAULT_HANDLER);
	Thread->FaultEndpoint = ServiceEndpoint;
    }
    return STATUS_SUCCESS;
}

NTSTATUS KeEnableSystemServices(IN PTHREAD Thread)
{
    return KiEnableThreadServiceEndpoint(Thread, SERVICE_TYPE_SYSTEM_SERVICE);
}

VOID KiDeleteThreadEndpoint(IN OPTIONAL PIPC_ENDPOINT Endpoint)
{
    if (Endpoint != NULL) {
	KeDestroyEndpoint(Endpoint);
	KiFreePool(Endpoint);
    }
}

/*
 * This will delete all the client-side service endpoints and release the
 * reply cap (in the NTOS CSpace) previously reserved for the thread.
 *
 * Note this is called by the delete routine of the THREAD object so it should
 * not assert when the endpoint is NULL.
 */
VOID KeDisableThreadServices(IN PTHREAD Thread)
{
    extern CNODE MiNtosCNode;
    if (Thread->ReplyEndpoint.TreeNode.Cap != 0) {
	KeUninitializeIpcEndpoint(&Thread->ReplyEndpoint);
    }
    KiDeleteThreadEndpoint(Thread->SystemServiceEndpoint);
    KiDeleteThreadEndpoint(Thread->WdmServiceEndpoint);
    KiDeleteThreadEndpoint(Thread->FaultEndpoint);
}

/*
 * Enable the WDM service endpoint.
 */
NTSTATUS KeEnableWdmServices(IN PTHREAD Thread)
{
    return KiEnableThreadServiceEndpoint(Thread, SERVICE_TYPE_WDM_SERVICE);
}

/*
 * Enable the thread fault handler endpoint.
 */
NTSTATUS KeEnableThreadFaultHandler(IN PTHREAD Thread)
{
    return KiEnableThreadServiceEndpoint(Thread, SERVICE_TYPE_FAULT_HANDLER);
}

NTSTATUS KeEnableSystemThreadFaultHandler(IN PSYSTEM_THREAD Thread)
{
    assert(Thread != NULL);
    extern CNODE MiNtosCNode;

    MWORD Handle = OBJECT_TO_GLOBAL_HANDLE(Thread);
    assert(Handle != 0);
    MWORD IPCBadge = Handle | SERVICE_TYPE_SYSTEM_THREAD_FAULT_HANDLER;
    RET_ERR(KiEnableClientServiceEndpoint(&Thread->ReplyEndpoint,
					  &Thread->FaultEndpoint,
					  &MiNtosCNode,
					  IPCBadge));
    assert(Thread->FaultEndpoint != NULL);

    return STATUS_SUCCESS;
}

NTSTATUS KeEnableDriverServiceNotification(IN PNOTIFICATION Notification,
					   IN PCNODE CNode,
					   IN ULONG SignalGroupIndex)
{
    assert(SignalGroupIndex + 2 < seL4_BadgeBits);
    return KeDeriveNotification(Notification, CNode,
				&KiExecutiveServiceNotification,
				1UL << (SignalGroupIndex + 2));
}

NTSTATUS KeLoadThreadContext(IN MWORD ThreadCap,
			     IN PTHREAD_CONTEXT Context)
{
    assert(ThreadCap != 0);
    int Error = seL4_TCB_ReadRegisters(ThreadCap, 0, 0,
				       sizeof(THREAD_CONTEXT) / sizeof(MWORD),
				       Context);

    if (Error != 0) {
	DbgTrace("seL4_TCB_ReadRegisters failed for thread cap 0x%zx with error %d\n",
		 ThreadCap, Error);
	return SEL4_ERROR(Error);
    }

    return STATUS_SUCCESS;
}

static NTSTATUS KiSetThreadContext(IN MWORD ThreadCap,
				   IN PTHREAD_CONTEXT Context,
				   IN BOOLEAN ResumeThread)
{
    assert(ThreadCap != 0);
    int Error = seL4_TCB_WriteRegisters(ThreadCap, ResumeThread, 0,
					sizeof(THREAD_CONTEXT) / sizeof(MWORD),
					Context);

    if (Error != 0) {
	DbgTrace("seL4_TCB_WriteRegisters failed for thread cap 0x%zx with error %d\n",
		 ThreadCap, Error);
	return SEL4_ERROR(Error);
    }

    return STATUS_SUCCESS;
}

NTSTATUS KeSetThreadContext(IN MWORD ThreadCap,
			    IN PTHREAD_CONTEXT Context)
{
    return KiSetThreadContext(ThreadCap, Context, FALSE);
}

/*
 * Set the integer context of the thread object.
 */
NTSTATUS KeContinue(IN ASYNC_STATE AsyncState,
                    IN PTHREAD_CONTEXT Context)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    NTSTATUS Status = KiSetThreadContext(Thread->TreeNode.Cap, Context, TRUE);
    return NT_SUCCESS(Status) ? STATUS_NTOS_NO_REPLY : Status;
}

static inline BOOLEAN KiServiceValidateArgument(IN MWORD MsgWord,
						IN OPTIONAL ULONG Size,
						IN BOOLEAN Optional)
{
    if (MsgWord == 0) {
	return Optional;
    }
    SERVICE_ARGUMENT Arg = { .Word = MsgWord };
    if (Arg.BufferStart > SVC_MSGBUF_SIZE) {
	DbgTrace("Argument is outside service message buffer: start offset 0x%x\n",
		 Arg.BufferStart);
	return FALSE;
    }
    if (!IS_ALIGNED_BY(Arg.BufferStart, SVC_MSGBUF_ALIGN)) {
	DbgTrace("Argument buffer un-aligned: buffer offset 0x%x\n",
		 Arg.BufferStart);
	return FALSE;
    }
    if (((ULONG)(Arg.BufferStart) + Arg.BufferSize) > SVC_MSGBUF_SIZE) {
	DbgTrace("Argument buffer too large: start 0x%x, size 0x%x\n",
		 Arg.BufferStart, Arg.BufferSize);
	return FALSE;
    }
    if (Size && Arg.BufferSize != Size) {
	DbgTrace("Invalid argument size: expected 0x%x, got 0x%x\n",
		 Size, Arg.BufferSize);
	return FALSE;
    }
    return TRUE;
}

static inline BOOLEAN KiValidateThreadContext(IN MWORD IpcBufferServerAddr,
					      IN MWORD MsgWord,
					      IN BOOLEAN Optional)
{
    return KiServiceValidateArgument(MsgWord, sizeof(THREAD_CONTEXT), Optional);
}

static inline BOOLEAN KiValidatePortMessage(IN MWORD IpcBufferServerAddr,
					    IN MWORD MsgWord,
					    IN BOOLEAN Optional)
{
    if (MsgWord == 0) {
	return Optional;
    }
    if (!KiServiceValidateArgument(MsgWord, 0, FALSE)) {
	return FALSE;
    }
    SERVICE_ARGUMENT Arg = { .Word = MsgWord };
    if (Arg.BufferSize < sizeof(PORT_MESSAGE) ||
	Arg.BufferSize > LPC_MAX_MESSAGE_LENGTH) {
	return FALSE;
    }
    PPORT_MESSAGE Message = KiServiceGetArgument(IpcBufferServerAddr, MsgWord);
    return Message->TotalLength == Arg.BufferSize;
}

static inline BOOLEAN KiValidateUnicodeString(IN MWORD IpcBufferServerAddr,
					      IN MWORD MsgWord,
					      IN BOOLEAN Optional)
{
    /* Allow NULL pointer if parameter is marked optional */
    if (MsgWord == 0) {
	return Optional;
    }
    /* Validate the buffer offset */
    SERVICE_ARGUMENT Arg = { .Word = MsgWord };
    if (!KiServiceValidateArgument(MsgWord, 0, FALSE)) {
	return FALSE;
    }
    PCSTR String = (PCSTR) KiServiceGetArgument(IpcBufferServerAddr, MsgWord);
    /* Validate that the string is NUL-terminated */
    if (String[Arg.BufferSize-1] != '\0') {
	return FALSE;
    }
    return TRUE;
}

static inline BOOLEAN KiValidateSid(IN MWORD IpcBufferServerAddr,
				    IN MWORD MsgWord,
				    IN BOOLEAN Optional)
{
    /* Allow NULL pointer if parameter is marked optional */
    if (MsgWord == 0) {
	return Optional;
    }
    /* Validate the buffer offset */
    SERVICE_ARGUMENT Arg = { .Word = MsgWord };
    if (!KiServiceValidateArgument(MsgWord, 0, FALSE)) {
	return FALSE;
    }
    /* Check that buffer is no smaller than the SID header */
    if (Arg.BufferSize < FIELD_OFFSET(SID, SubAuthority)) {
	DbgTrace("Invalid SID size: expected at least 0x%x, got 0x%x\n",
		 FIELD_OFFSET(SID, SubAuthority), Arg.BufferSize);
	return FALSE;
    }
    PISID Sid = KiServiceGetArgument(IpcBufferServerAddr, MsgWord);
    /* Validate that the size matches the number of sub-authorities. */
    ULONG Size = FIELD_OFFSET(SID, SubAuthority) +
	Sid->SubAuthorityCount * sizeof(Sid->SubAuthority[0]);
    if (Arg.BufferSize != Size) {
	DbgTrace("Invalid SID size: expected 0x%x, got 0x%x\n",
		 Size, Arg.BufferSize);
	return FALSE;
    }
    return TRUE;
}

static inline BOOLEAN KiValidateSecurityDescriptor(IN MWORD IpcBufferServerAddr,
						   IN MWORD MsgWord,
						   IN BOOLEAN Optional)
{
    /* Allow NULL pointer if parameter is marked optional */
    if (MsgWord == 0) {
	return Optional;
    }
    /* Validate the buffer offset */
    SERVICE_ARGUMENT Arg = { .Word = MsgWord };
    if (!KiServiceValidateArgument(MsgWord, 0, FALSE)) {
	return FALSE;
    }
    /* The client marshaler always passes a self-relative descriptor. */
    if (Arg.BufferSize < sizeof(SECURITY_DESCRIPTOR_RELATIVE)) {
	DbgTrace("Invalid security descriptor size: expected at least 0x%x, got 0x%x\n",
		 (ULONG)sizeof(SECURITY_DESCRIPTOR_RELATIVE), Arg.BufferSize);
	return FALSE;
    }
    PISECURITY_DESCRIPTOR_RELATIVE Sd = KiServiceGetArgument(IpcBufferServerAddr,
							     MsgWord);
    if (!RtlValidRelativeSecurityDescriptor(Sd, Arg.BufferSize, 0)) {
	DbgTrace("Security descriptor is invalid\n");
	return FALSE;
    }
    return TRUE;
}

static inline BOOLEAN SepValidateTokenPrivileges(IN MWORD IpcBufferServerAddr,
						 IN MWORD MsgWord,
						 IN BOOLEAN Optional)
{
    if (MsgWord == 0) {
	return Optional;
    }
    if (!KiServiceValidateArgument(MsgWord, 0, FALSE)) {
	return FALSE;
    }
    SERVICE_ARGUMENT Arg = { .Word = MsgWord };
    ULONG HeaderSize = FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges);
    if (Arg.BufferSize < HeaderSize) {
	return FALSE;
    }
    PTOKEN_PRIVILEGES NewState = KiServiceGetArgument(IpcBufferServerAddr,
						      MsgWord);
    ULONG MaxCount = (SVC_MSGBUF_SIZE - Arg.BufferStart - HeaderSize) /
	sizeof(LUID_AND_ATTRIBUTES);
    if (NewState->PrivilegeCount > MaxCount) {
	return FALSE;
    }
    ULONG Size = HeaderSize +
	NewState->PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES);
    return Arg.BufferSize == Size;
}

static inline PTOKEN_PRIVILEGES SepUnmarshalTokenPrivileges(IN MWORD IpcBufferServerAddr,
							    IN MWORD MsgWord)
{
    return (PTOKEN_PRIVILEGES)KiServiceGetArgument(IpcBufferServerAddr,
						   MsgWord);
}

static inline BOOLEAN KiValidateObjectAttributes(IN MWORD IpcBufferServerAddr,
						 IN MWORD MsgWord,
						 IN BOOLEAN Optional)
{
    /* Allow NULL pointer if parameter is marked optional */
    if (MsgWord == 0) {
	return Optional;
    }
    /* Validate the buffer offset */
    SERVICE_ARGUMENT Arg = { .Word = MsgWord };
    if (!KiServiceValidateArgument(MsgWord, 0, FALSE)) {
	return FALSE;
    }
    /* Validate the buffer size */
    if (Arg.BufferSize < sizeof(OB_OBJECT_ATTRIBUTES_HEADER)) {
	return FALSE;
    }
    OB_OBJECT_ATTRIBUTES_HEADER Header;
    RtlCopyMemory(&Header, &SVC_MSGBUF_OFFSET_TO_ARG(IpcBufferServerAddr,
						     Arg.BufferStart, CHAR),
		  sizeof(Header));
    if (Header.Length != sizeof(OBJECT_ATTRIBUTES)) {
	return FALSE;
    }
    if (Header.SecurityQualityOfService.Length != 0) {
	SECURITY_QUALITY_OF_SERVICE *Qos = &Header.SecurityQualityOfService;
	if (Qos->Length != sizeof(*Qos) ||
	    !VALID_IMPERSONATION_LEVEL(Qos->ImpersonationLevel)) {
	    return FALSE;
	}
    }
    /* Object name can be NULL. */
    if (Arg.BufferSize == sizeof(OB_OBJECT_ATTRIBUTES_HEADER)) {
	return TRUE;
    }
    PUCHAR Buffer = KiServiceGetArgument(IpcBufferServerAddr, MsgWord);
    if (Buffer[Arg.BufferSize - 1] != '\0') {
	return FALSE;
    }
    return TRUE;
}

/*
 * When unmarshaling an OBJECT_ATTRIBUTES argument we allocate the OB_OBJECT_ATTRIBUTES
 * struct on the stack and pass it around by value. This way we don't need to invoke
 * ExAllocatePoolWithTag which might fail.
 */
static inline OB_OBJECT_ATTRIBUTES KiUnmarshalObjectAttributes(IN MWORD IpcBufferAddr,
							       IN MWORD MsgWord)
{
    SERVICE_ARGUMENT Arg = { .Word = MsgWord };
    ULONG MsgOffset = Arg.BufferStart;
    ULONG MsgSize = Arg.BufferSize;
    OB_OBJECT_ATTRIBUTES ObjAttr;
    memset(&ObjAttr, 0, sizeof(OB_OBJECT_ATTRIBUTES));
    if (MsgWord != 0) {
	OB_OBJECT_ATTRIBUTES_HEADER Header;
	RtlCopyMemory(&Header, &SVC_MSGBUF_OFFSET_TO_ARG(IpcBufferAddr, MsgOffset, CHAR),
		      sizeof(Header));
	ObjAttr.RootDirectory = Header.RootDirectory;
	ObjAttr.Attributes = (Header.Attributes & ~OBJ_HAS_SECURITY_QOS) |
	    (Header.SecurityQualityOfService.Length != 0 ? OBJ_HAS_SECURITY_QOS : 0);
	ObjAttr.SecurityQualityOfService = Header.SecurityQualityOfService;
	MsgOffset += sizeof(Header);
	if (MsgSize == sizeof(OB_OBJECT_ATTRIBUTES_HEADER)) {
	    ObjAttr.ObjectNameBuffer = NULL;
	} else {
	    ObjAttr.ObjectNameBuffer = &SVC_MSGBUF_OFFSET_TO_ARG(IpcBufferAddr,
								 MsgOffset, CHAR);
	}
    }
    return ObjAttr;
}

/*
 * Returns TRUE if the pointer falls in the service message buffer
 * of the given thread.
 */
BOOLEAN KePtrInSvcMsgBuf(IN MWORD Ptr, IN PTHREAD Thread)
{
    return (Ptr >= Thread->IpcBufferClientAddr) &&
	(Ptr < (Thread->IpcBufferClientAddr + IPC_BUFFER_COMMIT));
}

static inline NTSTATUS KiServiceMapBuffer5(IN PTHREAD Thread,
					   OUT BOOLEAN *Mapped,
					   OUT PVOID *ServerAddress,
					   IN MWORD ClientAddress,
					   IN MWORD BufferLength)
{
    if (BufferLength == 0) {
	return STATUS_INVALID_PARAMETER;
    }
    if (KePtrInSvcMsgBuf(ClientAddress, Thread)) {
	MWORD MsgBufOffset = ClientAddress - Thread->IpcBufferClientAddr;
	if (MsgBufOffset >= SVC_MSGBUF_SIZE) {
	    assert(FALSE);
	    return STATUS_INVALID_USER_BUFFER;
	}
	*ServerAddress = (PVOID)(Thread->IpcBufferServerAddr + MsgBufOffset);
	*Mapped = FALSE;
    } else {
	RET_ERR(MmMapUserBuffer(&Thread->Process->VSpace, ClientAddress,
				BufferLength, ServerAddress));
	*Mapped = TRUE;
    }
    return STATUS_SUCCESS;
}

static inline NTSTATUS KiMapPortMessage(IN PTHREAD Thread,
					OUT BOOLEAN *Mapped,
					OUT PPORT_MESSAGE *ServerAddress,
					IN MWORD ClientAddress)
{
    if (!KiValidatePortMessage(Thread->IpcBufferServerAddr, ClientAddress, FALSE)) {
	return STATUS_INVALID_PARAMETER;
    }
    *Mapped = FALSE;
    *ServerAddress = KiServiceGetArgument(Thread->IpcBufferServerAddr, ClientAddress);
    return STATUS_SUCCESS;
}

static inline NTSTATUS KiMapHardErrorMessage(IN PTHREAD Thread,
					     OUT BOOLEAN *Mapped,
					     OUT PHARDERROR_MSG *ServerAddress,
					     IN MWORD ClientAddress)
{
    PPORT_MESSAGE PortMessage = NULL;
    RET_ERR(KiMapPortMessage(Thread, Mapped, &PortMessage, ClientAddress));
    PHARDERROR_MSG Message = (PHARDERROR_MSG)PortMessage;
    if (!KiValidateHardErrorMessage(Message)) {
	return STATUS_INVALID_MESSAGE;
    }
    *ServerAddress = Message;
    return STATUS_SUCCESS;
}

static inline NTSTATUS KiServiceMapBuffer6(IN PTHREAD Thread,
					   OUT BOOLEAN *Mapped,
					   OUT PVOID *ServerAddress,
					   IN MWORD ClientAddress,
					   IN MWORD BufferLength,
					   IN UNUSED MWORD BufferType)
{
    return KiServiceMapBuffer5(Thread, Mapped, ServerAddress, ClientAddress, BufferLength);
}

static inline VOID KiServiceUnmapBuffer3(IN BOOLEAN Mapped,
					 IN PVOID ServerAddress,
					 IN UNUSED ULONG BufferSize)
{
    if (Mapped) {
	assert(ServerAddress != NULL);
	MmUnmapUserBuffer(ServerAddress);
    }
}

static inline VOID KiServiceUnmapBuffer4(IN BOOLEAN Mapped,
					 IN PVOID ServerAddress,
					 IN ULONG BufferSize,
					 IN UNUSED MWORD BufferType)
{
    KiServiceUnmapBuffer3(Mapped, ServerAddress, BufferSize);
}

#define KI_GET_7TH_ARG(_1,_2,_3,_4,_5,_6,_7,...)	_7
#define KiServiceMapBuffer(...)				\
    KI_GET_7TH_ARG(__VA_ARGS__, KiServiceMapBuffer6,	\
		   KiServiceMapBuffer5)(__VA_ARGS__)
#define KI_GET_5TH_ARG(_1,_2,_3,_4,_5,...)	_5
#define KiServiceUnmapBuffer(...)			\
    KI_GET_5TH_ARG(__VA_ARGS__, KiServiceUnmapBuffer4,	\
		   KiServiceUnmapBuffer3)(__VA_ARGS__)

static inline NTSTATUS KiServiceMapPfnDb(IN PTHREAD Thread,
					 OUT BOOLEAN *Mapped,
					 OUT PULONG_PTR *ServerAddress,
					 IN MWORD ClientAddress,
					 IN MWORD PfnCount)
{
    return KiServiceMapBuffer(Thread, Mapped, (PPVOID)ServerAddress,
			      ClientAddress, PfnCount * sizeof(ULONG_PTR));
}

static inline NTSTATUS KiServiceMapHandleArray(IN PTHREAD Thread,
					       OUT BOOLEAN *Mapped,
					       OUT PHANDLE *ServerAddress,
					       IN MWORD ClientAddress,
					       IN MWORD HandleCount)
{
    return KiServiceMapBuffer(Thread, Mapped, (PPVOID)ServerAddress,
			      ClientAddress, HandleCount * sizeof(HANDLE));
}

static inline NTSTATUS KiServiceMapPnpControlBuffer(IN PTHREAD Thread,
						    OUT BOOLEAN *Mapped,
						    OUT PVOID *ServerAddress,
						    IN MWORD ClientAddress,
						    IN MWORD BufferLength,
						    IN PLUGPLAY_CONTROL_CLASS ControlClass)
{
    RET_ERR(KiServiceMapBuffer6(Thread, Mapped, ServerAddress, ClientAddress,
				BufferLength, ControlClass));
    PVOID Buffer = *ServerAddress;
    assert(Buffer);

    switch (ControlClass) {
    case PlugPlayControlEnumerateDevice:
    {
	PIO_PNP_CONTROL_ENUMERATE_DEVICE_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_ENUMERATE_DEVICE_DATA) +
	    Data->DeviceInstanceLength) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlRegisterNewDevice:
    case PlugPlayControlDeregisterDevice:
    case PlugPlayControlInitializeDevice:
    case PlugPlayControlStartDevice:
    case PlugPlayControlUnlockDevice:
    case PlugPlayControlResetDevice:
    case PlugPlayControlHaltDevice:
    {
	PIO_PNP_CONTROL_DEVICE_CONTROL_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_DEVICE_CONTROL_DATA) +
	    Data->DeviceInstanceLength) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlQueryAndRemoveDevice:
    {
	PIO_PNP_CONTROL_QUERY_REMOVE_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_QUERY_REMOVE_DATA) +
	    Data->DeviceInstanceLength + Data->VetoNameLength) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlUserResponse:
	if (BufferLength != sizeof(PLUGPLAY_CONTROL_USER_RESPONSE_DATA)) {
	    goto err;
	}
	break;

    case PlugPlayControlGetInterfaceDeviceList:
    {
	PIO_PNP_CONTROL_INTERFACE_DEVICE_LIST_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_INTERFACE_DEVICE_LIST_DATA) +
	    Data->DeviceInstanceLength + Data->BufferSize) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlProperty:
    {
	PIO_PNP_CONTROL_PROPERTY_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_PROPERTY_DATA) +
	    Data->DeviceInstanceLength + Data->BufferSize) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlDeviceClassAssociation:
    {
	PIO_PNP_CONTROL_CLASS_ASSOCIATION_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_CLASS_ASSOCIATION_DATA) +
	    Data->DeviceInstanceLength + Data->ReferenceNameLength +
	    Data->SymbolicLinkNameLength) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength + Data->ReferenceNameLength - 1] !=
	    '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlGetRelatedDevice:
    {
	PIO_PNP_CONTROL_RELATED_DEVICE_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_RELATED_DEVICE_DATA) +
	    Data->TargetDeviceInstanceLength + Data->RelatedDeviceInstanceLength) {
	    goto err;
	}
	if (Data->TargetDeviceInstance[Data->TargetDeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlGetInterfaceDeviceAlias:
    {
	PIO_PNP_CONTROL_INTERFACE_ALIAS_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_INTERFACE_ALIAS_DATA) +
	    Data->SymbolicLinkNameLength + Data->AliasSymbolicLinkNameLength) {
	    goto err;
	}
	if (Data->SymbolicLinkName[Data->SymbolicLinkNameLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlDeviceStatus:
    {
	PIO_PNP_CONTROL_STATUS_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_STATUS_DATA) +
	    Data->DeviceInstanceLength) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlGetDeviceDepth:
    {
	PIO_PNP_CONTROL_DEPTH_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_DEPTH_DATA) +
	    Data->DeviceInstanceLength) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlQueryDeviceRelations:
    {
	PIO_PNP_CONTROL_DEVICE_RELATIONS_DATA Data =Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_DEVICE_RELATIONS_DATA) +
	    Data->DeviceInstanceLength + Data->BufferSize) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlRetrieveDock:
    {
	PIO_PNP_CONTROL_RETRIEVE_DOCK_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_RETRIEVE_DOCK_DATA) +
	    Data->DeviceInstanceLength) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    case PlugPlayControlQueryHardwareIDs:
    case PlugPlayControlQueryCompatibleIDs:
    {
	PIO_PNP_CONTROL_QUERY_IDS_DATA Data = Buffer;
	if (BufferLength != sizeof(IO_PNP_CONTROL_QUERY_IDS_DATA) +
	    Data->DeviceInstanceLength + Data->BufferSize) {
	    goto err;
	}
	if (Data->DeviceInstance[Data->DeviceInstanceLength - 1] != '\0') {
	    goto err;
	}
	break;
    }

    default:
	/* Unimplemented control class */
	assert(FALSE);
    }
    return STATUS_SUCCESS;

err:
    KiServiceUnmapBuffer3(*Mapped, Buffer, BufferLength);
    *ServerAddress = NULL;
    return STATUS_INVALID_PARAMETER;
}

static inline NTSTATUS KiServiceMapDirObjInfoBuffer(IN PTHREAD Thread,
						    OUT BOOLEAN *Mapped,
						    OUT PCHAR *ServerAddress,
						    IN MWORD ClientAddress,
						    IN MWORD BufferLength)
{
    return KiServiceMapBuffer5(Thread, Mapped, (PPVOID)ServerAddress,
			       ClientAddress, BufferLength);
}

static inline NTSTATUS KiServiceMapPnpEventBuffer(IN PTHREAD Thread,
						  OUT BOOLEAN *Mapped,
						  OUT PIO_PNP_EVENT_BLOCK *Buffer,
						  IN MWORD ClientAddress,
						  IN MWORD BufferLength)
{
    if (BufferLength < FIELD_OFFSET(IO_PNP_EVENT_BLOCK, DeviceClass)) {
	return STATUS_BUFFER_TOO_SMALL;
    }

    return KiServiceMapBuffer5(Thread, Mapped, (PPVOID)Buffer,
			       ClientAddress, BufferLength);
}

NTSTATUS KiServiceSaveReplyCap(IN PTHREAD Thread)
{
    assert(Thread->ReplyEndpoint.TreeNode.CNode != NULL);
    int Error = seL4_CNode_SaveCaller(Thread->ReplyEndpoint.TreeNode.CNode->TreeNode.Cap,
				      Thread->ReplyEndpoint.TreeNode.Cap,
				      MmCapTreeNodeGetDepth(&Thread->ReplyEndpoint.TreeNode));
    if (Error != 0) {
	KeDbgDumpIPCError(Error);
	return SEL4_ERROR(Error);
    }
    return STATUS_SUCCESS;
}

static inline VOID KiCheckAsyncStackEmpty(IN PASYNC_CONTEXT Ctx)
{
    for (ULONG i = 0; i < ARRAYSIZE(Ctx->AsyncStack.Stack); i++) {
	assert(Ctx->AsyncStack.Stack[i] == 0);
    }
}

static inline VOID KiBindAsyncContextToThread(IN PTHREAD Thread,
					      IN PASYNC_CONTEXT AsyncCtx)
{
    /* The async context should be in the deactivated state, meaning that its Thread
     * pointer is set to NULL.*/
    assert(!AsyncCtx->Thread);
    AsyncCtx->Thread = Thread;
    ObReferenceObjectByPointer(Thread);
}

static inline VOID KiUnbindAsyncContextFromThread(IN PASYNC_CONTEXT AsyncCtx)
{
    PTHREAD Thread = AsyncCtx->Thread;
    assert(Thread);
    AsyncCtx->Thread = NULL;
    ObDereferenceObject(Thread);
}

NTSTATUS KiGetAsyncContext(IN PTHREAD Thread,
			   IN OPTIONAL ULONG MsgBufferEnd,
			   OUT PASYNC_CONTEXT *pAsyncCtx)
{
    if (Thread->AsyncObjMaxId) {
	assert(Thread->AsyncObjUsedMap);
	/* Check if we have an unused async object id. */
	LONG AsyncObjId = GetFirstZeroBit(Thread->AsyncObjUsedMap, Thread->AsyncObjMaxId);
	if (AsyncObjId < 0 || AsyncObjId > Thread->AsyncObjMaxId) {
	    return STATUS_ASYNC_NO_MORE_ID;
	}
	PASYNC_CONTEXT AsyncCtx = Thread->AsyncContexts[AsyncObjId];
	if (AsyncCtx) {
	    /* We set the Thread member to NULL and the async obj id to
	     * KE_INVALID_ASYNC_OBJ_ID when deactivating an async context. */
	    assert(!AsyncCtx->Thread);
	    assert(AsyncCtx->AsyncObjId == KE_INVALID_ASYNC_OBJ_ID);
	    KiCheckAsyncStackEmpty(AsyncCtx);
	    /* If the async obj is already allocated, check whether it has enough space
	     * to save the message buffer. If not, allocate more space. */
	    if (AsyncCtx->SavedMsgBufSize < MsgBufferEnd) {
		PVOID SavedMsgBuf = ExAllocatePoolWithTag(MsgBufferEnd, NTOS_KE_TAG);
		if (!SavedMsgBuf) {
		    return STATUS_ASYNC_NO_MEMORY;
		}
		if (AsyncCtx->SavedMsgBuf) {
		    ExFreePoolWithTag(AsyncCtx->SavedMsgBuf, NTOS_KE_TAG);
		}
		AsyncCtx->SavedMsgBufSize = MsgBufferEnd;
		AsyncCtx->SavedMsgBuf = SavedMsgBuf;
	    }
	} else {
	    AsyncCtx = ExAllocatePoolWithTag(sizeof(ASYNC_CONTEXT), NTOS_KE_TAG);
	    if (!AsyncCtx) {
		return STATUS_ASYNC_NO_MEMORY;
	    }
	    PVOID SavedMsgBuf = NULL;
	    if (MsgBufferEnd) {
		SavedMsgBuf = ExAllocatePoolWithTag(MsgBufferEnd, NTOS_KE_TAG);
		if (!SavedMsgBuf) {
		    ExFreePoolWithTag(AsyncCtx, NTOS_KE_TAG);
		    return STATUS_ASYNC_NO_MEMORY;
		}
	    }
	    KeInitializeTimer(&AsyncCtx->WaitTimer, SynchronizationTimer);
	    Thread->AsyncContexts[AsyncObjId] = AsyncCtx;
	    AsyncCtx->SavedMsgBufSize = MsgBufferEnd;
	    AsyncCtx->SavedMsgBuf = SavedMsgBuf;
	}
	AsyncCtx->AsyncObjId = AsyncObjId;
	AsyncCtx->MsgBufferEnd = MsgBufferEnd;
	SetBit(Thread->AsyncObjUsedMap, AsyncObjId);
	*pAsyncCtx = AsyncCtx;
    } else {
	assert(Thread->AsyncContexts[0]);
	assert(Thread->AsyncContexts[0]->AsyncObjId == 0);
	KiCheckAsyncStackEmpty(Thread->AsyncContexts[0]);
	*pAsyncCtx = Thread->AsyncContexts[0];
    }
    KiBindAsyncContextToThread(Thread, *pAsyncCtx);
    return STATUS_SUCCESS;
}

/*
 * This routine is called when an async context is completed. It cleans up the async
 * context for reuse and unbinds the async context from the thread.
 */
VOID KiPutAsyncContext(IN PASYNC_CONTEXT AsyncCtx)
{
    /* Before we return, on debug build we check that the async function has
     * correctly poped the async stack (by using ASYNC_RETURN rather than return). */
    KiCheckAsyncStackEmpty(AsyncCtx);
    ULONG AsyncObjId = AsyncCtx->AsyncObjId;
    assert(AsyncObjId != KE_INVALID_ASYNC_OBJ_ID);
    PTHREAD Thread = AsyncCtx->Thread;
    assert(Thread);
    assert(AsyncCtx == Thread->AsyncContexts[AsyncObjId]);
    if (Thread->AsyncObjMaxId) {
	/* Detach the async context from the thread, but do not deallocate the async
	 * context because the client will most likely need another async context
	 * immediately. */
	assert(Thread->AsyncObjUsedMap);
	ClearBit(Thread->AsyncObjUsedMap, AsyncCtx->AsyncObjId);
	AsyncCtx->AsyncObjId = KE_INVALID_ASYNC_OBJ_ID;
	AsyncCtx->MsgBufferEnd = 0;
	AsyncCtx->SvcNum = 0;
	AsyncCtx->WdmSvc = FALSE;
	AsyncCtx->Pending = FALSE;
	AsyncCtx->DeliverApc = FALSE;
	RtlZeroMemory(&AsyncCtx->AsyncStack, sizeof(AsyncCtx->AsyncStack));
	RtlZeroMemory(&AsyncCtx->SavedParams, sizeof(AsyncCtx->SavedParams));
    } else {
	/* If the thread is running in synchronous mode, we do not need to do anything
	 * other than detaching the async context from the thread. */
	assert(!AsyncCtx->AsyncObjId);
	assert(!AsyncCtx->MsgBufferEnd);
	assert(!AsyncCtx->SavedMsgBufSize);
	assert(!AsyncCtx->SavedMsgBuf);
	assert(!Thread->AsyncObjUsedMap);
	assert(!Thread->AsyncResumeRoutine);
	assert(!Thread->AsyncRoutineContext);
    }
    KiUnbindAsyncContextFromThread(AsyncCtx);
}

/* The actual handling of system services is in the generated file below. */
#include <ntos_syssvc_gen.c>
#include <ntos_wdmsvc_gen.c>

NTSTATUS KiAsyncContinue(IN PASYNC_CONTEXT AsyncContext)
{
    if (AsyncContext->WdmSvc) {
	return KiResumeWdmService(AsyncContext);
    } else {
	return KiResumeSystemService(AsyncContext);
    }
}

static VOID KiDumpThreadFault(IN seL4_Fault_t Fault,
			      IN PTHREAD Thread,
			      IN BOOLEAN Unhandled,
			      IN KI_DBG_PRINTER DbgPrinter)
{
    PPROCESS Process = Thread->Process;
    assert(Process);
    DbgPrinter("\n==============================================================================\n"
		"%s %s in thread %s|%p\n",
	       Unhandled ? "Unhandled" : "Caught",
	       KiDbgGetFaultName(Fault),
	       KEDBG_THREAD_TO_FILENAME(Thread), Thread);
    KiDbgDumpFault(Fault, DbgPrinter);
    THREAD_CONTEXT Context;
    NTSTATUS Status = KeLoadThreadContext(Thread->TreeNode.Cap, &Context);
    if (!NT_SUCCESS(Status)) {
	DbgPrinter("Unable to dump thread context. Error 0x%08x\n", Status);
    }
    KiDumpThreadContext(&Context, DbgPrinter);
    DbgPrinter("MODULE %s  MAPPED [%p, %p)\n", KEDBG_THREAD_TO_FILENAME(Thread),
	       (PVOID)Process->InitInfo.ImageBase,
	       (PVOID)(Process->InitInfo.ImageBase + Process->ImageVirtualSize));
    DbgPrinter("MODULE ntdll.dll  MAPPED [%p, %p)\n",
	       (PVOID)Process->InitInfo.NtdllViewBase,
	       (PVOID)(Process->InitInfo.NtdllViewBase + Process->InitInfo.NtdllViewSize));
    DbgPrinter("==============================================================================\n");
}

static VOID KiDumpSystemThreadFault(IN seL4_Fault_t Fault,
				    IN PSYSTEM_THREAD Thread,
				    IN KI_DBG_PRINTER DbgPrinter)
{
    DbgPrinter("\n==============================================================================\n"
	       "Unhandled %s in system thread %s (thread obj %p thread entry %p)\n",
	       KiDbgGetFaultName(Fault), Thread->DebugName, Thread, Thread->EntryPoint);
    KiDbgDumpFault(Fault, DbgPrinter);
    THREAD_CONTEXT Context;
    NTSTATUS Status = KeLoadThreadContext(Thread->TreeNode.Cap, &Context);
    if (!NT_SUCCESS(Status)) {
	DbgPrinter("Unable to dump thread context. Error 0x%08x\n", Status);
    }
    KiDumpThreadContext(&Context, DbgPrinter);
    DbgPrinter("==============================================================================\n");
}

#define MIN_USER_EXCEPTION_STACK    (256)

NTSTATUS KeDispatchUserException(IN PTHREAD Thread,
				 IN ULONG ExceptionCode,
				 IN MWORD ExceptionAddress,
				 IN ULONG NumberOfParameters,
				 IN MWORD ExceptionParameters[])
{
    assert(NumberOfParameters <= EXCEPTION_MAXIMUM_PARAMETERS);
    /* Note this code path corresponds to the FirstChance == TRUE logic
     * in the KiDispatchException function of the Windows/ReactOS code
     * (ntoskrnl/ke/i386/exp.c in ReactOS). The second chance exception
     * handling is done in NtRaiseException. */
    THREAD_CONTEXT Context;
    RET_ERR(KeLoadThreadContext(Thread->TreeNode.Cap, &Context));
    MWORD StackPointer = Context._STACK_POINTER;
    MWORD AlignedStackPointer = ALIGN_DOWN_BY(StackPointer, GCC_STACK_ALIGNMENT);
    MWORD ContextSize = ALIGN_UP_BY(sizeof(CONTEXT), GCC_STACK_ALIGNMENT);
    MWORD ExceptionRecordSize = ALIGN_UP_BY(sizeof(EXCEPTION_RECORD), GCC_STACK_ALIGNMENT);
    /* In addition to the CONTEXT and EXCEPTION_RECORD we also include the minimal stack
     * space needed to handle an exception and the redzone required by the ABI(s). */
    MWORD MinFreeUserStack = ContextSize + ExceptionRecordSize +
	MIN_USER_EXCEPTION_STACK + REDZONE_SIZE + GCC_STACK_ALIGNMENT;

    /* Check if the user stack is valid and has enough space. If ok,
     * map the user stack into server address space so we can copy the
     * exception context onto the user stack. If not, try committing more
     * space. If that fails, then we have no choice but to terminate the process. */
    if (AlignedStackPointer < MinFreeUserStack) {
	return STATUS_NO_MEMORY;
    }
    MWORD WindowSize = MinFreeUserStack + StackPointer - AlignedStackPointer;
    PCHAR MappedUserStack = 0;
    NTSTATUS Status = MmMapUserBuffer(&Thread->Process->VSpace,
				      AlignedStackPointer - MinFreeUserStack,
				      WindowSize,
				      (PPVOID)&MappedUserStack);
    if (!NT_SUCCESS(Status) && (Status != STATUS_NOT_COMMITTED)) {
	return Status;
    } else if (Status == STATUS_NOT_COMMITTED) {
	/* If the user stack is reserved but not committed, try committing more
	 * space, and then attempt to map the user buffer for a second time. */
	RET_ERR(MmCommitVirtualMemoryEx(&Thread->Process->VSpace,
					AlignedStackPointer - MinFreeUserStack,
					WindowSize, TRUE));
	RET_ERR(MmMapUserBuffer(&Thread->Process->VSpace,
				AlignedStackPointer - MinFreeUserStack,
				WindowSize,
				(PPVOID)&MappedUserStack));
    }

    /* If we got here, the user stack must have been mapped successfully. */
    assert(MappedUserStack != NULL);
    /*
     * The stack organization is as follows (left is lower address):
     *
     * |------------------------|--------|----------|-------|-------|----------------|---------|
     * |MIN_USER_EXCEPTION_STACK|PCONTEXT|PEXCEPTION|PADDING|CONTEXT|EXCEPTION_RECORD| REDZONE |
     * |------------------------|--------|----------|-------|-------|----------------|---------|
     * ^                        ^                                                              ^
     * ^                        NewStackPointer                              AlignedStackPointer
     * ^
     * MappedUserStack (in server address space)
     */
    MWORD *Params = (PVOID)(MappedUserStack + MIN_USER_EXCEPTION_STACK);
    PCONTEXT UserContext = (PVOID)((MWORD)Params + GCC_STACK_ALIGNMENT);
    memset(UserContext, 0, ContextSize + ExceptionRecordSize);
    KiPopulateUserExceptionContext(UserContext, &Context);
    PEXCEPTION_RECORD ExceptionRecord = (PVOID)((MWORD)UserContext + ContextSize);
    ExceptionRecord->ExceptionCode = ExceptionCode;
    ExceptionRecord->ExceptionAddress = (PVOID)ExceptionAddress;
    ExceptionRecord->NumberParameters = NumberOfParameters;
    for (ULONG i = 0; i < NumberOfParameters; i++) {
	ExceptionRecord->ExceptionInformation[i] = ExceptionParameters[i];
    }

    /* Set the thread context to dispatch to KiUserExceptionDispatcher. */
    MWORD NewStackPointer = AlignedStackPointer - ExceptionRecordSize -
	ContextSize - REDZONE_SIZE - GCC_STACK_ALIGNMENT;
    Params[0] = NewStackPointer + GCC_STACK_ALIGNMENT;
    Params[1] = AlignedStackPointer - REDZONE_SIZE - ExceptionRecordSize;
    MmUnmapUserBuffer(MappedUserStack);
    Context._STACK_POINTER = NewStackPointer;
    Context._INSTRUCTION_POINTER = Thread->Process->UserExceptionDispatcher;
    RET_ERR(KeSetThreadContext(Thread->TreeNode.Cap, &Context));
    DbgTrace("Dispatched thread %s to client address %p with context:\n",
	     Thread->DebugName, (PVOID)Thread->Process->UserExceptionDispatcher);
    KiDumpThreadContext(&Context, DbgPrint);
    PsResumeThread(Thread);
    return STATUS_SUCCESS;
}

#if defined(_M_IX86) || defined(_M_AMD64)
/*
 * This table converts the x86/amd64 exception code to the NT status code.
 */
static NTSTATUS KiUserExceptionCodeTable[] = {
    STATUS_INTEGER_DIVIDE_BY_ZERO,  /* 0x00 #DE (Divide Error) */
    STATUS_SINGLE_STEP,		    /* 0x01 #DB (Debug Exception) */
    STATUS_UNSUCCESSFUL,	    /* 0x02 Non-maskable Interrupt */
    STATUS_BREAKPOINT,		    /* 0x03 #BP (Breakpoint Exception) */
    STATUS_INTEGER_OVERFLOW,	    /* 0x04 #OF (Overflow Exception) */
    STATUS_ARRAY_BOUNDS_EXCEEDED,   /* 0x05 #BR (BOUND Range Exceeded) */
    STATUS_ILLEGAL_INSTRUCTION,	    /* 0x06 #UD (Invalid Opcode Code) */
    STATUS_FLOAT_INVALID_OPERATION, /* 0x07 #NM (Device Not Available) */
    STATUS_UNSUCCESSFUL,	    /* 0x08 #DF (Double Fault Exception) */
    STATUS_UNSUCCESSFUL,	    /* 0x09 Reserved */
    STATUS_UNSUCCESSFUL,	    /* 0x0A #TS (Invalid TSS Exception) */
    STATUS_UNSUCCESSFUL,	    /* 0x0B #NP (Segment Not Present) */
    STATUS_UNSUCCESSFUL,	    /* 0x0C #SS (Stack Fault Exception) */
    STATUS_ACCESS_VIOLATION,	    /* 0x0D #GP (General Protection Fault) */
    STATUS_ACCESS_VIOLATION,	    /* 0x0E #PF (Page Fault Exception) */
    STATUS_UNSUCCESSFUL,	    /* 0x0F Reserved */
    STATUS_FLOAT_INVALID_OPERATION, /* 0x10 #MF (x87 Floating-Point Exception) */
    STATUS_DATATYPE_MISALIGNMENT,   /* 0x11 #AC (Alignment Check) */
    STATUS_UNSUCCESSFUL,            /* 0x12 #MC (Machine Check) */
    STATUS_FLOAT_INVALID_OPERATION, /* 0x13 #XF (SIMD Floating-Point Exception) */
};

/*
 * This routine converts the architecture-specific user exception number to the NT
 * exception code.
 */
static NTSTATUS KiConvertExceptionCode(IN ULONG ExceptionCode,
				       IN PTHREAD Thread,
				       IN MWORD ExceptionAddress)
{
    if (ExceptionCode >= ARRAYSIZE(KiUserExceptionCodeTable)) {
	return STATUS_UNSUCCESSFUL;
    } else {
	ExceptionCode = KiUserExceptionCodeTable[ExceptionCode];
    }

    /* In the case of illegal instruction, we check if it's an invalid lock
     * sequence. Note we don't need to worry about access violations here
     * because system wouldn't send an illegal instruction exception if the
     * IP points to invalid memory. */
    if (ExceptionCode == STATUS_ILLEGAL_INSTRUCTION) {
	/* Check for LOCK prefix */
	PUCHAR MappedExceptionAddress = NULL;
	NTSTATUS Status = MmMapUserBuffer(&Thread->Process->VSpace,
					  ExceptionAddress,
					  sizeof(UCHAR),
					  (PPVOID)&MappedExceptionAddress);
	if (!NT_SUCCESS(Status)) {
	    return ExceptionCode;
	}
	if (*MappedExceptionAddress == 0xF0) {
	    ExceptionCode = STATUS_INVALID_LOCK_SEQUENCE;
	}
	MmUnmapUserBuffer(MappedExceptionAddress);
    }
    return ExceptionCode;
}

#elif defined(_M_ARM64)

static NTSTATUS KiConvertExceptionCode(IN ULONG ExceptionCode,
				       IN PTHREAD Thread,
				       IN MWORD ExceptionAddress)
{
    switch (ExceptionCode) {
    case 0x00: /* Unknown reason / Undefined Instruction */
	return STATUS_ILLEGAL_INSTRUCTION;

    case 0x07: /* Floating point / SIMD */
	return STATUS_FLOAT_INVALID_OPERATION;

    case 0x30: /* Watchpoint (Lower EL) */
    case 0x31: /* Watchpoint (Same EL) */
	return STATUS_DATATYPE_MISALIGNMENT;

    case 0x3C: /* Software Breakpoint (BRK) */
	return STATUS_BREAKPOINT;

    default:
	/* Fallback for unhandled hardware traps */
	return STATUS_UNSUCCESSFUL;
    }
}

#else
#error "Unsupported architecture"
#endif

/*
 * Attempt to handle the thread fault. Return STATUS_SUCCESS if the
 * fault is handled and thread should be resumed. Return error if the
 * fault cannot be handled and the thread should be terminated.
 */
static VOID KiHandleThreadFault(IN PTHREAD Thread,
				IN seL4_Fault_t Fault)
{
    assert(Thread != NULL);

    ULONG ExceptionCode = 0;
    MWORD ExceptionAddress = 0;
    ULONG NumberParameters = 0;
    MWORD ExceptionParameter = 0;
    THREAD_CONTEXT Context = {};
    NTSTATUS Status;
    switch (seL4_Fault_get_seL4_FaultType(Fault)) {
    case seL4_Fault_VMFault:
	/* Call the MM page fault handler to try to handle the page fault.
	 * The page fault handler will either resume the thread (when it
	 * successfully handled the fault), or call KeDispatchUserException
	 * to dispatch SEH. */
	MmHandleThreadVmFault(Thread, seL4_Fault_VMFault_get_Addr(Fault),
			      seL4_Fault_VMFault_get_IP(Fault),
			      seL4_Fault_VMFault_get_FSR(Fault));
	return;
    case seL4_Fault_UserException:
	ExceptionCode = seL4_Fault_UserException_get_Number(Fault);
	ExceptionAddress = seL4_Fault_UserException_get_FaultIP(Fault);
	NumberParameters = 1;
	ExceptionParameter = seL4_Fault_UserException_get_Code(Fault);
	ExceptionCode = KiConvertExceptionCode(ExceptionCode, Thread, ExceptionAddress);
	break;
    case seL4_Fault_CapFault:
	ExceptionCode = STATUS_INVALID_HANDLE;
	goto ctx;
    case seL4_Fault_UnknownSyscall:
	ExceptionCode = STATUS_INVALID_SYSTEM_SERVICE;
    ctx:
	IF_ERR_GOTO(fail, Status, KeLoadThreadContext(Thread->TreeNode.Cap, &Context));
	ExceptionAddress = Context._INSTRUCTION_POINTER;
	break;
    default:
	Status = STATUS_UNSUCCESSFUL;
	goto fail;
    }

    Status = KeDispatchUserException(Thread, ExceptionCode, ExceptionAddress,
				     NumberParameters, &ExceptionParameter);
    if (NT_SUCCESS(Status)) {
	return;
    }
fail:
    /* SEH dispatch failed. Print a message and terminate the thread. */
    KiDumpThreadFault(Fault, Thread, TRUE, HalVgaPrint);
    PsTerminateThread(Thread, Status, NULL);
}

static inline VOID KiReplyThread(IN PTHREAD Thread,
				 IN NTSTATUS Status,
				 IN ULONG NumApc,
				 IN BOOLEAN MoreToCome)
{
    seL4_SetMR(0, Status);
    seL4_SetMR(1, NumApc);
    seL4_SetMR(2, MoreToCome);
    if (Thread != NULL) {
	seL4_Send(Thread->ReplyEndpoint.TreeNode.Cap, seL4_MessageInfo_new(0, 0, 0, 3));
    } else {
	seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 3));
    }
}

VOID KiDispatchExecutiveServices()
{
    MWORD Badge = 0;
    while (TRUE) {
	seL4_MessageInfo_t Request = seL4_Recv(KiExecutiveServiceEndpoint.TreeNode.Cap, &Badge);
	ULONG SvcNum = seL4_MessageInfo_get_label(Request);
	ULONG ReqMsgLength = seL4_MessageInfo_get_length(Request);
	ULONG NumUnwrappedCaps = seL4_MessageInfo_get_capsUnwrapped(Request);
	ULONG NumExtraCaps = seL4_MessageInfo_get_extraCaps(Request);
	DbgTrace("Got message label 0x%x length %d unwrapped caps %d extra caps %d badge 0x%zx\n",
		 SvcNum, ReqMsgLength, NumUnwrappedCaps, NumExtraCaps, Badge);
	if (SERVICE_TYPE_IS_NOTIFICATION(Badge)) {
	    Badge >>= 1;
	    /* The service notification is bound to our TCB. The timer IRQ handler
	     * thread signals this notification to wake us up and check the expired
	     * timer list. A client driver process signals this notification to wake
	     * us up to check its outgoing IO packet buffer. The badge we have received
	     * here is a bitwise OR of the timer notification bit (bit 1) and the
	     * signal group bits for each drivers that have signaled the notification. */
	    if (Badge & 1) {
		/* Check the expired timer list and wake up any thread that is waiting on them */
		KiSignalExpiredTimerList();
	    }
	    Badge >>= 1;
	    if (Badge) {
		IoReceiveIoPacketsFromDrivers(Badge);
	    }
	    /* Although the message we got corresponds to a notification, we still need
	     * to reply to the message. Otherwise the next Recv will block indefinitely. */
	    seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
	} else if (GLOBAL_HANDLE_GET_FLAG(Badge) == SERVICE_TYPE_FAULT_HANDLER) {
	    /* The thread has faulted. */
	    PTHREAD Thread = GLOBAL_HANDLE_TO_OBJECT(Badge);
	    assert(Thread);
	    /* A faulting thread cannot be in the suspended state (a suspended thread
	     * is not running, and therefore cannot generate faults). By the same token
	     * it cannot be in the ready thread list. */
	    assert(!Thread->Suspended);
	    assert(!ListHasEntry(&KiReadyThreadList, &Thread->ReadyListLink));
	    seL4_Fault_t Fault = seL4_getFault(Request);
#ifdef CONFIG_DEBUG_BUILD
	    KiDumpThreadFault(Fault, Thread, FALSE, DbgPrint);
#endif
	    KiHandleThreadFault(Thread, Fault);
	} else if (GLOBAL_HANDLE_GET_FLAG(Badge) == SERVICE_TYPE_SYSTEM_THREAD_FAULT_HANDLER) {
	    /* The system thread has faulted. For system threads we always terminate the
	     * thread. */
	    PSYSTEM_THREAD Thread = (PSYSTEM_THREAD)GLOBAL_HANDLE_TO_OBJECT(Badge);
	    assert(Thread);
	    seL4_Fault_t Fault = seL4_getFault(Request);
#ifdef CONFIG_DEBUG_BUILD
	    KiDumpSystemThreadFault(Fault, Thread, DbgPrint);
#endif
	    KiDumpSystemThreadFault(Fault, Thread, HalVgaPrint);
	    PsTerminateSystemThread(Thread);
	} else {
	    ULONG MsgBufferEnd = 0;
	    ULONG NumApc = 0;
	    BOOLEAN MoreToCome = FALSE;
	    /* Reject the system service call if the service message is invalid. */
	    if ((NumUnwrappedCaps != 0) || (NumExtraCaps != 0)) {
		DbgTrace("Invalid system service message (%d unwrapped caps, %d extra caps)\n",
			 NumUnwrappedCaps, NumExtraCaps);
		KiReplyThread(NULL, STATUS_INVALID_SYSTEM_SERVICE, 0, FALSE);
	    } else {
		/* Thread is always a valid pointer since the client cannot modify the badge */
		assert(Badge != 0);
		PTHREAD Thread = GLOBAL_HANDLE_TO_OBJECT(Badge);
#ifdef CONFIG_DEBUG_BUILD
		/* On debug build we check that the async function has correctly poped the
		 * async stack (by using ASYNC_RETURN rather than return). This should have
		 * been caught by the KiCheckAsyncStackEmpty when we reply to the client but
		 * we want to make sure (async calls are hard to debug!). */
		for (ULONG i = 0; i <= Thread->AsyncObjMaxId; i++) {
		    if (Thread->AsyncContexts[i] &&
			Thread->AsyncContexts[i]->AsyncObjId == KE_INVALID_ASYNC_OBJ_ID) {
			KiCheckAsyncStackEmpty(Thread->AsyncContexts[i]);
		    }
		}
#endif
		NTSTATUS Status;
		ULONG AsyncObjId = 0;
		BOOLEAN ReplyCapSaved = FALSE;
		if (GLOBAL_HANDLE_GET_FLAG(Badge) == SERVICE_TYPE_WDM_SERVICE) {
		    DbgTrace("Got driver call from thread %p (%s)\n",
			     Thread, KEDBG_THREAD_TO_FILENAME(Thread));
		    Status = KiHandleWdmService(SvcNum, Thread, ReqMsgLength,
						&MsgBufferEnd, &AsyncObjId, &ReplyCapSaved);
		} else {
		    assert(GLOBAL_HANDLE_GET_FLAG(Badge) == SERVICE_TYPE_SYSTEM_SERVICE);
		    DbgTrace("Got call from thread %p (%s)\n",
			     Thread, KEDBG_THREAD_TO_FILENAME(Thread));
		    Status = KiHandleSystemService(SvcNum, Thread, ReqMsgLength,
						   &MsgBufferEnd, &AsyncObjId, &ReplyCapSaved);
		}
		/* If the service handler returned USER APC status, we should deliver APCs */
		if (Status == STATUS_USER_APC) {
		    NumApc = KiDeliverApc(Thread, MsgBufferEnd, &MoreToCome);
		}
		if (Status == STATUS_ASYNC_PENDING) {
		    /* Note in the case that Status is STATUS_ASYNC_PENDING and thread is
		     * in synchronous execution mode, we should not reply to the client. */
		    if (Thread->AsyncObjMaxId) {
			assert(AsyncObjId <= Thread->AsyncObjMaxId ||
			       AsyncObjId == KE_INVALID_ASYNC_OBJ_ID);
			/* In this case the service routine did not allocate an async
			 * object. We should simply reply with NumApc == 0. */
			if (AsyncObjId == KE_INVALID_ASYNC_OBJ_ID) {
			    AsyncObjId = 0;
			}
			/* Mark the thread as not suspended since we are not waiting
			 * synchronously for an async procedure to continue. Note we do
			 * not add the thread back to the ready list here, as the thread
			 * is running in asynchronous execution mode. */
			Thread->Suspended = FALSE;
			KiReplyThread(ReplyCapSaved ? Thread : NULL, Status, AsyncObjId, FALSE);
		    }
		} else if (Status != STATUS_NTOS_NO_REPLY) {
		    KiReplyThread(ReplyCapSaved ? Thread : NULL, Status, NumApc, MoreToCome);
		}
	    }
	}
	/* Check if any other thread is awaken and attempt to continue the execution of
	 * its service handler from the saved context. */
	while (!IsListEmpty(&KiReadyThreadList)) {
	    PTHREAD ReadyThread = CONTAINING_RECORD(KiReadyThreadList.Flink,
						    THREAD, ReadyListLink);
	    assert(!ReadyThread->Suspended);
	    ULONG AsyncObjId = ReadyThread->SuspendedAsyncObjId;
	    assert(AsyncObjId <= ReadyThread->AsyncObjMaxId);
	    assert(ReadyThread->AsyncContexts);
	    PASYNC_CONTEXT AsyncCtx = ReadyThread->AsyncContexts[AsyncObjId];
	    assert(AsyncCtx);
	    assert(AsyncCtx->AsyncObjId == AsyncObjId);
	    assert(AsyncCtx->Thread == ReadyThread);
	    assert(AsyncCtx->Pending);
	    AsyncCtx->Pending = FALSE;
	    NTSTATUS Status = KiAsyncContinue(AsyncCtx);
	    if (ReadyThread->AsyncObjMaxId) {
		ReadyThread->SuspendedAsyncObjId = KE_INVALID_ASYNC_OBJ_ID;
	    }
	    /* Regardless of whether the handler function has completed, we should
	     * remove the thread from the ready list. In the case that the async status
	     * is still pending (because the handler function has blocked on a different
	     * async wait), it is important that we do not wake up the thread too soon. */
	    if (Status != STATUS_NTOS_NO_REPLY) {
		RemoveEntryList(&ReadyThread->ReadyListLink);
	    }
	    /* Reply to the thread if the handler function has completed */
	    if (Status != STATUS_ASYNC_PENDING) {
		ULONG NumApc = 0;
		BOOLEAN MoreToCome = FALSE;
		/* If the service handler returned USER APC status, we should deliver APCs */
		if (Status == STATUS_USER_APC) {
		    NumApc = KiDeliverApc(ReadyThread, AsyncCtx->MsgBufferEnd, &MoreToCome);
		}
		KiPutAsyncContext(AsyncCtx);
		if (Status != STATUS_NTOS_NO_REPLY) {
		    /* We return the service status via the zeroth message register and
		     * the number of APCs via the label of the message */
		    KiReplyThread(ReadyThread, Status, NumApc, MoreToCome);
		}
	    } else if (ReadyThread->AsyncObjMaxId) {
		/* If we are running in asynchronous mode (but was suspended due to
		 * the wait in NtAsyncContinue), reply to the thread). This will cause
		 * the client-side stub to return to whoever called NtAsyncContinue.
		 * Note like in the case above, we need to reset the Suspended flag
		 * of the thread (set by, say KeWaitForSingleObject) back to FALSE. */
		ReadyThread->Suspended = FALSE;
		KiReplyThread(ReadyThread, Status, 0, 0);
	    }
	}
	/* Check to see if any driver has IO packets queued on them, and send them. */
	IoSubmitIoPacketsToDrivers();
	KiUpdateUserSharedTimeData();
    }
}
