/*
 * COPYRIGHT:       See COPYING in the top level directory
 * PROJECT:         ReactOS Client/Server Runtime SubSystem
 * FILE:            subsystems/win32/csrsrv/api.c
 * PURPOSE:         CSR Server DLL API LPC Implementation
 *                  "\Windows\ApiPort" port process management functions
 * PROGRAMMERS:     Alex Ionescu (alex@relsoft.net)
 */

/* INCLUDES *******************************************************************/

#include "srv.h"
#include <stdio.h>

#define MAX_ASYNC_OBJ_COUNT		64

#define CSR_FIBER_STACK_COMMIT		(4 * PAGE_SIZE)
#define CSR_FIBER_STACK_RESERVE		(8 * PAGE_SIZE)

static PFIBER CsrpMasterFiber;
static PCSR_THREAD CsrpAsyncObjMap[MAX_ASYNC_OBJ_COUNT];
static LIST_ENTRY CsrpResumedThreadList;

/* PRIVATE FUNCTIONS ***********************************************************/

static NTSTATUS CsrpMapPortView(IN PCSR_PROCESS CsrProcess, OUT PVOID *ServerViewBase,
				OUT PVOID *ClientViewBase)
{
    NTSTATUS Status;
    HANDLE SectionHandle;
    LARGE_INTEGER SectionSize;
    SIZE_T ViewSize;

    SectionSize.QuadPart = CSR_CSRSS_SECTION_SIZE;
    Status = NtCreateSection(&SectionHandle, SECTION_ALL_ACCESS, NULL, &SectionSize,
			     PAGE_READWRITE, SEC_RESERVE, NULL);
    if (!NT_SUCCESS(Status))
	return Status;

    *ServerViewBase = NULL;
    ViewSize = 0;
    Status = NtMapViewOfSection(SectionHandle, NtCurrentProcess(), ServerViewBase,
				0, 0, NULL, &ViewSize, ViewUnmap, 0,
				PAGE_READWRITE);
    if (NT_SUCCESS(Status)) {
	*ClientViewBase = NULL;
	ViewSize = 0;
	Status = NtMapViewOfSection(SectionHandle, CsrProcess->ProcessHandle,
				    ClientViewBase, 0, 0, NULL, &ViewSize,
				    ViewUnmap, 0, PAGE_READWRITE);
	if (!NT_SUCCESS(Status))
	    NtUnmapViewOfSection(NtCurrentProcess(), *ServerViewBase);
    }

    NtClose(SectionHandle);
    return Status;
}

static NTAPI NTSTATUS CsrpAllocateStackForFiber(IN SIZE_T StackCommitSize,
						IN SIZE_T StackReserveSize,
						OUT PINITIAL_TEB InitialTeb)
{
    if (StackCommitSize > StackReserveSize) {
	assert(FALSE);
	return STATUS_INVALID_PARAMETER;
    }

    /* Reserve memory for the stack */
    PVOID AllocatedStackBase = NULL;
    NTSTATUS Status = NtAllocateVirtualMemory(NtCurrentProcess(),
					      (PVOID *)&AllocatedStackBase,
					      0, &StackReserveSize,
					      MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(Status)) {
	DPRINT1("Failure to reserve stack for CSR fiber: %x\n", Status);
	return Status;
    }

    /* Allocate memory for the stack */
    PVOID StackLimit = (PCHAR)AllocatedStackBase + StackReserveSize - StackCommitSize;
    Status = NtAllocateVirtualMemory(NtCurrentProcess(),
				     (PVOID *)&StackLimit, 0, &StackCommitSize,
				     MEM_COMMIT, PAGE_READWRITE);
    if (!NT_SUCCESS(Status)) {
	DPRINT1("Failure to allocate stack for CSR fiber: %x\n", Status);
	NtFreeVirtualMemory(NtCurrentProcess(), (PVOID *)&AllocatedStackBase,
			    &StackReserveSize, MEM_RELEASE);
	return Status;
    }

    RtlZeroMemory(InitialTeb, sizeof(INITIAL_TEB));
    InitialTeb->AllocatedStackBase = AllocatedStackBase;
    InitialTeb->StackBase = (PVOID)((ULONG_PTR)AllocatedStackBase + StackReserveSize);
    InitialTeb->StackLimit = StackLimit;
    return STATUS_SUCCESS;
}

static VOID CsrpSetFiberContextReturnValue(IN PFIBER Fiber,
					   IN ULONG Value)
{
    assert(Fiber);
#ifdef _M_IX86
    Fiber->FiberContext.Eax = Value;
#elif defined(_M_AMD64)
    Fiber->FiberContext.Rax = Value;
#elif defined(_M_ARM64)
    Fiber->FiberContext.X0 = Value;
#else
#error "Unsupported architecture"
#endif
}

static VOID CsrpSetMasterFiberReturnValue(IN CSR_REPLY_CODE ReplyCode)
{
    CsrpSetFiberContextReturnValue(CsrpMasterFiber, ReplyCode);
}

static VOID CsrpFiberEntryPoint(VOID)
{
    PFIBER Fiber = (PFIBER)NtCurrentTeb()->NtTib.FiberData;
    PCSR_THREAD CsrThread = Fiber->FiberData;
    PCSR_THREAD_PRIVATE Private = CsrThread->CsrPrivate;

    while (TRUE) {
	/* Call the API, get the reply code and return the result */
	CSR_REPLY_CODE ReplyCode = CsrReplyImmediately;
	Private->CsrMsg.Status =
	    Private->ServerDll->DispatchTable[Private->ApiId](CsrThread,
							      &Private->CsrMsg,
							      &ReplyCode);
	CsrpSetMasterFiberReturnValue(ReplyCode);
	RtlSwitchToFiber(CsrpMasterFiber);
    }
}

static VOID CsrpInitializeFiberContext(IN PFIBER Fiber)
{
#if defined(_M_IX86) || defined(_M_AMD64)
    PULONG_PTR StackTop = Fiber->StackBase;
    /* The fiber is entered with a jump instead of a call, so provide a NULL
     * return address and the stack alignment expected at function entry. */
    StackTop[-1] = 0;
#endif
#ifdef _M_IX86
    Fiber->FiberContext.Eip = (ULONG_PTR)CsrpFiberEntryPoint;
    Fiber->FiberContext.Esp = (ULONG_PTR)&StackTop[-1];
#elif defined(_M_AMD64)
    Fiber->FiberContext.Rip = (ULONG_PTR)CsrpFiberEntryPoint;
    Fiber->FiberContext.Rsp = (ULONG_PTR)&StackTop[-1];
#elif defined(_M_ARM64)
    Fiber->FiberContext.Pc = (ULONG_PTR)CsrpFiberEntryPoint;
    Fiber->FiberContext.Sp = (ULONG_PTR)Fiber->StackBase;
#else
#error "Unsupported architecture"
#endif
}

NTSTATUS CsrpAllocateFiberForThread(IN PCSR_THREAD CsrThread)
{
    assert(!CsrThread->CsrPrivate);
    PCSR_THREAD_PRIVATE Private = RtlAllocateHeap(RtlGetProcessHeap(), HEAP_ZERO_MEMORY,
						  sizeof(CSR_THREAD_PRIVATE));
    Private->AsyncObjId = KE_INVALID_ASYNC_OBJ_ID;
    if (!Private) {
	return STATUS_NO_MEMORY;
    }
    NTSTATUS Status = RtlCreateFiber(CSR_FIBER_STACK_COMMIT, CSR_FIBER_STACK_RESERVE,
				     TRUE, CsrpAllocateStackForFiber, CsrThread,
				     &Private->Fiber);
    if (!NT_SUCCESS(Status)) {
	RtlFreeHeap(RtlGetProcessHeap(), 0, Private);
	return Status;
    }
    CsrThread->CsrPrivate = Private;
    CsrpInitializeFiberContext(Private->Fiber);
    return STATUS_SUCCESS;
}


/*++
 * @name CsrpApiHandleConnectionRequest
 *
 * The CsrpApiHandleConnectionRequest routine handles and accepts a new
 * connection request to the CSR API LPC Port.
 *
 * @param ClientId
 *        Client ID of the connecting client.
 *
 * @param ConnectInfo
 *        Information of the connection request.
 *
 * @return STATUS_SUCCESS in case of success, or status code which caused
 *         the routine to error.
 *
 * @remarks This routine is responsible for attaching the Shared Section to
 *          new clients connecting to CSR.
 *
 *--*/
static NTSTATUS CsrpApiHandleConnectionRequest(IN PCLIENT_ID ClientId,
					       IN PCSR_API_CONNECTINFO ConnectInfo)
{
    NTSTATUS Status = STATUS_SUCCESS;
    PCSR_PROCESS CsrProcess = NULL;
    BOOLEAN AllowConnection = FALSE;
    PVOID ServerViewBase = NULL, ClientViewBase = NULL;

    /* Acquire the Process Lock */
    CsrpAcquireProcessLock();

    /* Lookup the CSR Thread object. If not found, this means that the thread is
     * not registered with csrss (usually from the subsystem DLL calling CsrCreateProcess),
     * so deny the request. */
    PCSR_THREAD CsrThread = CsrpLocateClientThreadByThreadId(NULL, ClientId->UniqueThread);
    if (!CsrThread) {
	goto accept;
    }

    /* Get the CSR Process object. The process object cannot be NULL.
     * However if it is NULL, we will likewise deny connection request. */
    CsrProcess = CsrThread->Process;
    assert(CsrProcess);
    if (!CsrProcess) {
	goto accept;
    }

    /* Reference the Process */
    CsrpLockedReferenceClientProcess(CsrProcess);

    /* Attach the Shared Section. If any of the following failed, we will
     * deny the connection request. */
    Status = CsrpAttachSharedSection(CsrProcess, ConnectInfo);
    if (!NT_SUCCESS(Status)) {
	goto accept;
    }
    Status = CsrpMapPortView(CsrProcess, &ServerViewBase,  &ClientViewBase);
    if (!NT_SUCCESS(Status)) {
	goto accept;
    }

    /* Allow the connection and return debugging flag */
    ConnectInfo->DebugFlags = CsrSrv->DebugFlags;
    ConnectInfo->ClientViewBase = ClientViewBase;
    ConnectInfo->ServerViewBase = ServerViewBase;
    AllowConnection = TRUE;

accept:
    /* Save the Process ID */
    ConnectInfo->ServerProcessId = NtCurrentTeb()->NtTib.ClientId.UniqueProcess;

    /* Accept the Connection */
    ASSERT(!AllowConnection || (CsrProcess && CsrThread->CsrPrivate));
    Status = NtAcceptPort(NULL, CsrSrv->CsrApiPort,
			  AllowConnection ? (ULONG_PTR)ClientId->UniqueThread : 0,
			  ClientId, AllowConnection, &ConnectInfo->Header, NULL, NULL);
    if (!NT_SUCCESS(Status)) {
	DPRINT1("CSRSS: NtAcceptPort - failed.  Status == %X\n", Status);
	if (AllowConnection) {
	    NtUnmapViewOfSection(CsrProcess->ProcessHandle, ClientViewBase);
	    NtUnmapViewOfSection(NtCurrentProcess(), ServerViewBase);
	}
    } else if (AllowConnection) {
	if (CsrSrv->DebugFlags & 2) {
	    DPRINT1("CSRSS: ClientId: %p.%p has ServerView: Base=%p, Size=%x\n",
		    ClientId->UniqueProcess, ClientId->UniqueThread, ServerViewBase,
		    CSR_CSRSS_SECTION_SIZE);
	}

	/* Set the server-side view data in the process. */
	CsrProcess->ServerViewBase = ServerViewBase;
	CsrProcess->ServerViewBounds = (ULONG_PTR)ServerViewBase + CSR_CSRSS_SECTION_SIZE;
    } else {
	DPRINT1("CSRSS: Rejecting Connection Request from ClientId: %p.%p\n",
		ClientId->UniqueProcess, ClientId->UniqueThread);
    }

    /* Dereference the Process */
    if (CsrProcess)
	CsrpLockedDereferenceClientProcess(CsrProcess);

    /* Release the Process Lock */
    CsrpReleaseProcessLock();

    /* Return status to caller */
    return Status;
}

/*++
 * @name CsrpCaptureArguments
 * @implemented NT5.1
 *
 * The CsrpCaptureArguments routine validates a CSR Capture Buffer and
 * re-captures it into a server CSR Capture Buffer.
 *
 * @param CsrThread
 *        Pointer to the CSR Thread performing the validation.
 *
 * @param ApiMessage
 *        Pointer to the CSR API Message containing the Capture Buffer
 *        that needs to be validated.
 *
 * @return TRUE if validation succeeded, FALSE otherwise.
 *
 * @remarks None.
 *
 *--*/
static BOOLEAN CsrpCaptureArguments(IN PCSR_THREAD CsrThread,
				    IN PCSR_API_MESSAGE ApiMessage)
{
    PCSR_PROCESS CsrProcess = CsrThread->Process;
    PCSR_CAPTURE_BUFFER ClientCaptureBuffer, ServerCaptureBuffer = NULL;
    ULONG_PTR EndOfClientBuffer = 0;
    SIZE_T SizeOfBufferThroughOffsetsArray = 0;
    SIZE_T BufferDistance;
    ULONG Length = 0;
    ULONG PointerCount = 0;
    PULONG_PTR OffsetPointer;
    ULONG_PTR CurrentOffset;
    ULONG_PTR ServerViewBase = (ULONG_PTR)CsrProcess->ServerViewBase;
    ULONG_PTR ServerViewBounds = CsrProcess->ServerViewBounds;

    /* Get the buffer we got from whoever called csrdll */
    ClientCaptureBuffer = ApiMessage->CsrCaptureData;

    /* Use SEH to validate and capture the client buffer */
    __try {
	/* Check whether at least the buffer's header is inside our mapped section */
	if (((ULONG_PTR)ClientCaptureBuffer < ServerViewBase) ||
	    (((ULONG_PTR)ClientCaptureBuffer +
	      FIELD_OFFSET(CSR_CAPTURE_BUFFER, PointerOffsetsArray)) >=
	     ServerViewBounds)) {
#ifdef CSR_DBG
	    DPRINT1("*** CSRSS: CaptureBuffer outside of ClientView 1\n");
	    if (NtCurrentPeb()->BeingDebugged)
		DbgBreakPoint();
#endif
	    /* Return failure */
	    ApiMessage->Status = STATUS_INVALID_PARAMETER;
	    return FALSE;
	}

	/* Capture the buffer length */
	Length = ((volatile CSR_CAPTURE_BUFFER *)ClientCaptureBuffer)->Size;

	/*
	 * Now check if the remaining of the buffer is inside our mapped section.
	 * Take also care for any possible wrap-around of the buffer end-address.
	 */
	EndOfClientBuffer = (ULONG_PTR)ClientCaptureBuffer + Length;
	if ((EndOfClientBuffer < (ULONG_PTR)ClientCaptureBuffer) ||
	    (EndOfClientBuffer >= ServerViewBounds)) {
#ifdef CSR_DBG
	    DPRINT1("*** CSRSS: CaptureBuffer outside of ClientView 2\n");
	    if (NtCurrentPeb()->BeingDebugged)
		DbgBreakPoint();
#endif
	    /* Return failure */
	    ApiMessage->Status = STATUS_INVALID_PARAMETER;
	    return FALSE;
	}

	/* Capture the pointer count */
	PointerCount = ((volatile CSR_CAPTURE_BUFFER *)ClientCaptureBuffer)->PointerCount;

	/*
	 * Check whether the total buffer size and the pointer count are consistent
	 * -- the array of offsets must be contained inside the buffer.
	 */
	SizeOfBufferThroughOffsetsArray = FIELD_OFFSET(CSR_CAPTURE_BUFFER,
						       PointerOffsetsArray) +
					  (PointerCount * sizeof(PVOID));
	if ((PointerCount > MAXUSHORT) || (SizeOfBufferThroughOffsetsArray > Length)) {
#ifdef CSR_DBG
	    DPRINT1("*** CSRSS: CaptureBuffer %p has bad length\n", ClientCaptureBuffer);
	    if (NtCurrentPeb()->BeingDebugged)
		DbgBreakPoint();
#endif
	    /* Return failure */
	    ApiMessage->Status = STATUS_INVALID_PARAMETER;
	    return FALSE;
	}
    } __except (EXCEPTION_EXECUTE_HANDLER) {
#ifdef CSR_DBG
	DPRINT1("*** CSRSS: Took exception during capture %lx\n",
		GetExceptionCode());
	if (NtCurrentPeb()->BeingDebugged)
	    DbgBreakPoint();
#endif
	/* Return failure */
	ApiMessage->Status = STATUS_INVALID_PARAMETER;
	return FALSE;
    }

    /* We validated the client buffer, now allocate the server buffer */
    ServerCaptureBuffer = RtlAllocateHeap(RtlGetProcessHeap(), HEAP_ZERO_MEMORY, Length);
    if (!ServerCaptureBuffer) {
	/* We're out of memory */
	ApiMessage->Status = STATUS_NO_MEMORY;
	return FALSE;
    }

    /*
     * Copy the client's buffer and ensure we use the correct buffer length
     * and pointer count we captured and used for validation earlier on.
     */
    __try {
	RtlMoveMemory(ServerCaptureBuffer, ClientCaptureBuffer, Length);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
#ifdef CSR_DBG
	DPRINT1("*** CSRSS: Took exception during capture %lx\n",
		GetExceptionCode());
	if (NtCurrentPeb()->BeingDebugged)
	    DbgBreakPoint();
#endif
	/* Failure, free the buffer and return */
	RtlFreeHeap(RtlGetProcessHeap(), 0, ServerCaptureBuffer);
	ApiMessage->Status = STATUS_INVALID_PARAMETER;
	return FALSE;
    }

    ServerCaptureBuffer->Size = Length;
    ServerCaptureBuffer->PointerCount = PointerCount;

    /* Calculate the difference between our buffer and the client's */
    BufferDistance = (ULONG_PTR)ServerCaptureBuffer - (ULONG_PTR)ClientCaptureBuffer;

    /*
     * All the pointer offsets correspond to pointers that point
     * to the server data buffer instead of the client one.
     */
    // PointerCount  = ServerCaptureBuffer->PointerCount;
    OffsetPointer = ServerCaptureBuffer->PointerOffsetsArray;
    while (PointerCount--) {
	CurrentOffset = *OffsetPointer;

	if (CurrentOffset != 0) {
	    /*
	     * Check whether the offset is pointer-aligned and whether
	     * it points inside CSR_API_MESSAGE::Data.ApiMessageData.
	     */
	    if (((CurrentOffset & (sizeof(PVOID) - 1)) != 0) ||
		(CurrentOffset < FIELD_OFFSET(CSR_API_MESSAGE, Data.ApiMessageData)) ||
		(CurrentOffset >= sizeof(CSR_API_MESSAGE))) {
#ifdef CSR_DBG
		DPRINT1("*** CSRSS: CaptureBuffer MessagePointer outside of message\n");
		if (NtCurrentPeb()->BeingDebugged)
		    DbgBreakPoint();
#endif
		/* Invalid pointer, fail */
		ApiMessage->Status = STATUS_INVALID_PARAMETER;
		break;
	    }

	    /* Get the pointer corresponding to the offset */
	    CurrentOffset += (ULONG_PTR)ApiMessage;

	    /* Validate the bounds of the current pointed pointer */
	    if ((*(PULONG_PTR)CurrentOffset >=
		 ((ULONG_PTR)ClientCaptureBuffer + SizeOfBufferThroughOffsetsArray)) &&
		(*(PULONG_PTR)CurrentOffset <= (EndOfClientBuffer - sizeof(PVOID)))) {
		/* Modify the pointed pointer to take into account its new position */
		*(PULONG_PTR)CurrentOffset += BufferDistance;
	    } else {
#ifdef CSR_DBG
		DPRINT1("*** CSRSS: CaptureBuffer MessagePointer outside of ClientView\n");
		if (NtCurrentPeb()->BeingDebugged)
		    DbgBreakPoint();
#endif
		/* Invalid pointer, fail */
		ApiMessage->Status = STATUS_INVALID_PARAMETER;
		break;
	    }
	}

	++OffsetPointer;
    }

    /* Check if we got success */
    if (ApiMessage->Status != STATUS_SUCCESS) {
	/* Failure, free the buffer and return */
	if (ServerCaptureBuffer) {
	    RtlFreeHeap(RtlGetProcessHeap(), 0, ServerCaptureBuffer);
	}
	return FALSE;
    } else {
	/* Success, save the previous buffer and use the server capture buffer */
	ServerCaptureBuffer->PreviousCaptureBuffer = ClientCaptureBuffer;
	ApiMessage->CsrCaptureData = ServerCaptureBuffer;
    }

    /* Success */
    return TRUE;
}

/*++
 * @name CsrpReleaseCapturedArguments
 * @implemented NT5.1
 *
 * The CsrpReleaseCapturedArguments routine releases a Capture Buffer
 * that was previously captured with CsrCaptureArguments.
 *
 * @param ApiMessage
 *        Pointer to the CSR API Message containing the Capture Buffer
 *        that needs to be released.
 *
 * @return None.
 *
 * @remarks None.
 *
 *--*/
VOID CsrpReleaseCapturedArguments(IN PCSR_API_MESSAGE ApiMessage)
{
    PCSR_CAPTURE_BUFFER ServerCaptureBuffer, ClientCaptureBuffer;
    SIZE_T BufferDistance;
    ULONG PointerCount;
    PULONG_PTR OffsetPointer;
    ULONG_PTR CurrentOffset;

    /* Get the server capture buffer */
    ServerCaptureBuffer = ApiMessage->CsrCaptureData;

    /* Do not continue if there is no captured buffer */
    if (!ServerCaptureBuffer)
	return;

    /* If there is one, get the corresponding client capture buffer */
    ClientCaptureBuffer = ServerCaptureBuffer->PreviousCaptureBuffer;

    /* Free the previous one and use again the client capture buffer */
    ServerCaptureBuffer->PreviousCaptureBuffer = NULL;
    ApiMessage->CsrCaptureData = ClientCaptureBuffer;

    /* Calculate the difference between our buffer and the client's */
    BufferDistance = (ULONG_PTR)ServerCaptureBuffer - (ULONG_PTR)ClientCaptureBuffer;

    /*
     * All the pointer offsets correspond to pointers that point
     * to the client data buffer instead of the server one (reverse
     * the logic of CsrCaptureArguments()).
     */
    PointerCount = ServerCaptureBuffer->PointerCount;
    OffsetPointer = ServerCaptureBuffer->PointerOffsetsArray;
    while (PointerCount--) {
	CurrentOffset = *OffsetPointer;

	if (CurrentOffset != 0) {
	    /* Get the pointer corresponding to the offset */
	    CurrentOffset += (ULONG_PTR)ApiMessage;

	    /* Modify the pointed pointer to take into account its new position */
	    *(PULONG_PTR)CurrentOffset -= BufferDistance;
	}

	++OffsetPointer;
    }

    /* Copy the data back into the client buffer */
    __try {
	RtlMoveMemory(ClientCaptureBuffer, ServerCaptureBuffer,
		      ServerCaptureBuffer->Size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
#ifdef CSR_DBG
	DPRINT1("*** CSRSS: Took exception during release %lx\n",
		GetExceptionCode());
	if (NtCurrentPeb()->BeingDebugged)
	    DbgBreakPoint();
#endif
	/* Return failure */
	ApiMessage->Status = GetExceptionCode();
    }

    /* Free our allocated buffer */
    RtlFreeHeap(RtlGetProcessHeap(), 0, ServerCaptureBuffer);
}

static NTAPI NTSTATUS CsrpAsyncYield(IN ULONG AsyncObjId)
{
    PFIBER Fiber = NtCurrentTeb()->NtTib.FiberData;
    if (Fiber == CsrpMasterFiber) {
	NTSTATUS Status;
	do {
	    Status = NtAsyncContinue(AsyncObjId, TRUE);
	} while (Status == STATUS_ASYNC_PENDING);
	assert(!IS_ASYNC_STATUS(Status));
	return Status;
    }
    PCSR_THREAD CsrThread = Fiber->FiberData;
    PCSR_THREAD_PRIVATE Private = CsrThread->CsrPrivate;
    if (Private->AsyncObjId == KE_INVALID_ASYNC_OBJ_ID) {
	assert(!CsrpAsyncObjMap[AsyncObjId]);
	CsrpAsyncObjMap[AsyncObjId] = CsrThread;
	CsrReferenceThread(CsrThread);
	NTSTATUS Status = STATUS_SUCCESS;
	if (!Private->ReplyPort) {
	    Status = NtReserveReplyPort(CsrSrv->CsrApiPort, &CsrThread->ClientId,
					&Private->ReplyPort);
	    if (!NT_SUCCESS(Status)) {
		return Status;
	    }
	}
	Status = NtSaveReplyPort(Private->ReplyPort);
	if (!NT_SUCCESS(Status)) {
	    assert(FALSE);
	    return Status;
	}
	Private->AsyncObjId = AsyncObjId;
    }
wait:
    assert(Private->AsyncObjId == AsyncObjId);
    CsrpSetMasterFiberReturnValue(CsrReplyPending);
    RtlSwitchToFiber(CsrpMasterFiber);
    NTSTATUS Status = NtAsyncContinue(AsyncObjId, FALSE);
    if (Status == STATUS_ASYNC_PENDING) {
	goto wait;
    }
    assert(!IS_ASYNC_STATUS(Status));
    return Status;
}

static NTAPI VOID CsrpResumeFiber(IN PVOID ApcContext,
				  IN ULONG AsyncObjId,
				  IN ULONG Reserved)
{
    UNREFERENCED_PARAMETER(ApcContext);
    UNREFERENCED_PARAMETER(Reserved);
    PCSR_THREAD CsrThread = CsrpAsyncObjMap[AsyncObjId];
    assert(CsrThread);
    PCSR_THREAD_PRIVATE Private = CsrThread->CsrPrivate;
    assert(Private->AsyncObjId == AsyncObjId);
    /* Resume the thread by adding it to the resume list */
    assert(!Private->ResumeListLink.Blink);
    assert(!Private->ResumeListLink.Flink);
    InsertTailList(&CsrpResumedThreadList, &Private->ResumeListLink);
}

static VOID CsrpCleanupAsyncObjForThread(IN PFIBER Fiber)
{
    PCSR_THREAD CsrThread = Fiber->FiberData;
    assert(CsrThread);
    PCSR_THREAD_PRIVATE Private = CsrThread->CsrPrivate;
    if (Private->AsyncObjId != KE_INVALID_ASYNC_OBJ_ID) {
	assert(CsrThread == CsrpAsyncObjMap[Private->AsyncObjId]);
	CsrpAsyncObjMap[Private->AsyncObjId] = NULL;
	CsrDereferenceThread(CsrThread);
	Private->AsyncObjId = KE_INVALID_ASYNC_OBJ_ID;
    }
    Private->ApiId = KE_INVALID_ASYNC_OBJ_ID;
    Private->ServerDll = NULL;
}

static NTSTATUS CsrpResumePendingThreads(VOID)
{
    NTSTATUS Status = STATUS_SUCCESS;

    LoopOverList(Private, &CsrpResumedThreadList, CSR_THREAD_PRIVATE, ResumeListLink) {
	RemoveEntryList(&Private->ResumeListLink);
	assert(NtCurrentTeb()->NtTib.FiberData == CsrpMasterFiber);
	CSR_REPLY_CODE ReplyCode = RtlSwitchToFiber(Private->Fiber);
	if (ReplyCode == CsrReplyImmediately || ReplyCode == CsrReplyDeadClient) {
	    Private->CsrMsg.Header.Type = LPC_REPLY;
	    Private->CsrMsg.Header.TotalLength = sizeof(CSR_API_MESSAGE);
	    Status = NtReplyPort(Private->ReplyPort, &Private->CsrMsg.Header, NULL);
	    Private->ReplyPort = 0;
	}
	CsrpCleanupAsyncObjForThread(Private->Fiber);
	if (!NT_SUCCESS(Status)) {
	    if (ReplyCode != CsrReplyDeadClient) {
		return Status;
	    }
	    DPRINT1("CSRSS: Failed to reply to dead client: 0x%08x\n", Status);
	    Status = STATUS_SUCCESS;
	}
    }
    return Status;
}

/*++
 * @name CsrpHandleConnectionClose
 *
 * The CsrpHandleConnectionClose routine handles a thread closing its
 * CSR API port connection, either due to it calling NtDisconnectPort,
 * or being forcibly terminated.
 *
 * @param ClientId
 *        Client ID of the client thread.
 *
 * @return STATUS_SUCCESS if successful. Error status if error.
 *
 * @remarks None.
 *
 *--*/
static NTSTATUS CsrpHandleConnectionClose(IN PCLIENT_ID ClientId)
{
    CsrpAcquireProcessLock();
    PCSR_THREAD CsrThread = CsrpLocateClientThreadByThreadId(NULL, ClientId->UniqueThread);
    if (!CsrThread) {
	CsrpReleaseProcessLock();
	return STATUS_NOT_FOUND;
    }
    /* If the thread is still in the resume list, forcibly remove it and clean up the
     * async object id. Note we don't need to clean up the reply port as that is
     * automatically cleaned up by the NT Executive. */
    PCSR_THREAD_PRIVATE Private = CsrThread->CsrPrivate;
    if (Private && Private->ResumeListLink.Flink) {
	assert(Private->ResumeListLink.Blink);
	assert(Private->AsyncObjId != KE_INVALID_ASYNC_OBJ_ID);
	/* CsrpCleanupAsyncObjForThread takes the process lock, so release it here. */
	CsrpReleaseProcessLock();
	NtAsyncCancel(Private->AsyncObjId);
	CsrpCleanupAsyncObjForThread(Private->Fiber);
	CsrpAcquireProcessLock();
    }

    CsrpLockedDereferenceClientThread(CsrThread);
    CsrpReleaseProcessLock();
    return STATUS_SUCCESS;
}

/*++
 * @name CsrApiRequestThread
 *
 * The CsrApiRequestThread routine handles incoming messages or connection
 * requests on the CSR API LPC Port.
 *
 * @param Parameter
 *        System-default user-defined parameter. Unused.
 *
 * @return The thread exit code, if the thread is terminated.
 *
 * @remarks Before listening on the port, the routine will first attempt
 *          to connect to the user subsystem.
 *
 *--*/
static NTAPI ULONG CsrpApiRequestThread(IN PVOID Parameter)
{
    UNREFERENCED_PARAMETER(Parameter);

    NTSTATUS Status = RtlConvertThreadToFiber(NULL, TRUE);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }
    CsrpMasterFiber = NtCurrentTeb()->NtTib.FiberData;
    assert(CsrpMasterFiber);

    assert(!NtCurrentTeb()->AsyncYield);
    NtCurrentTeb()->AsyncYield = CsrpAsyncYield;
    THREAD_EXECUTION_MODE ExecutionMode = {
	.AsyncObjMaxId = MAX_ASYNC_OBJ_COUNT - 1,
	.Flags = THREAD_ASYNC_SIGNAL_NOTIFICATION,
	.ResumeRoutine = CsrpResumeFiber
    };
    Status = NtSetThreadExecutionMode(&ExecutionMode);

    ULONG_PTR PortContext = 0;
    CSR_API_MESSAGE CsrMsg = {};
    Status = NtReceivePort(CsrSrv->CsrApiCommPort, &PortContext,
			   &CsrMsg.Header, sizeof(CsrMsg), NULL);
    while (TRUE) {
	if (PortContext == 0) {
	    /* We were notified due to an async completion. Deliver APCs, resume
	     * any completed client calls (due to the APC deliveries, which will
	     * add the pending thread to the resumed thread list), and receive
	     * from the port for the next message. */
	    NtTestAlert();
	    Status = CsrpResumePendingThreads();
	    if (!NT_SUCCESS(Status)) {
		return Status;
	    }
	    Status = NtReceivePort(CsrSrv->CsrApiCommPort, &PortContext,
				   &CsrMsg.Header, sizeof(CsrMsg), NULL);
	    continue;
	}

	/* For regular messages, an error status during receive is a fatal error */
	if (!NT_SUCCESS(Status)) {
	    return Status;
	}

	CSR_REPLY_CODE ReplyCode = CsrReplyImmediately;
	PPORT_MESSAGE ReplyMsg = &CsrMsg.Header;

	/* Get the Message Type */
	ULONG MessageType = CsrMsg.Header.Type &
	    ~(LPC_CONTINUATION_REQUIRED | LPC_NO_IMPERSONATE | LPC_LONG_MESSAGE);

	/* Get the lock for the lookup */
	CsrpAcquireProcessLock();

	/* Now do the lookup to get the CSR_THREAD */
	PCSR_THREAD CsrThread = CsrpLocateClientThreadByThreadId(NULL, (HANDLE)PortContext);

	/* We should always find the CSR thread object. */
	assert(CsrThread);
	if (!CsrThread) {
	    ReplyCode = CsrReplyAlreadySent;
	    goto Reply;
	}

	/* Reference the thread and release the lock */
	CsrpLockedReferenceClientThread(CsrThread);
	CsrpReleaseProcessLock();

	if (MessageType == LPC_REQUEST) {
	    /* This is an API call, get the Server ID */
	    ULONG ServerId = CSR_API_NUMBER_TO_SERVER_ID(CsrMsg.ApiNumber);

	    /* Make sure that the ID is within limits, and the Server DLL loaded */
	    PCSR_SERVER_DLL ServerDll = NULL;
	    if ((ServerId >= CSR_SERVER_DLL_MAX) ||
		(!(ServerDll = CsrSrv->LoadedServerDll[ServerId]))) {
		/* We are beyond the Maximum Server ID */
#ifdef CSR_DBG
		DPRINT1("CSRSS: %x is invalid ServerDllIndex (%p)\n", ServerId, ServerDll);
		if (NtCurrentPeb()->BeingDebugged)
		    DbgBreakPoint();
#endif
		RtlZeroMemory(&CsrMsg, sizeof(CsrMsg));
		CsrMsg.Header.Type = LPC_REPLY;
		CsrMsg.Header.TotalLength = sizeof(CSR_API_MESSAGE);
		CsrMsg.Status = STATUS_ILLEGAL_FUNCTION;
		goto Done;
	    }

	    /* Get the API ID, normalized with our Base ID */
	    ULONG ApiId = CSR_API_NUMBER_TO_API_ID(CsrMsg.ApiNumber) - ServerDll->ApiBase;

	    /* Make sure that the ID is within limits, and the entry exists */
	    if (ApiId >= ServerDll->HighestApiSupported) {
#ifdef CSR_DBG
		/* We are beyond the Maximum API ID, or it doesn't exist */
		DPRINT1("CSRSS: %x is invalid ApiTableIndex for %Z\n",
			CSR_API_NUMBER_TO_API_ID(CsrMsg.ApiNumber),
			&ServerDll->Name);
#endif
		RtlZeroMemory(&CsrMsg, sizeof(CsrMsg));
		CsrMsg.Header.Type = LPC_REPLY;
		CsrMsg.Header.TotalLength = sizeof(CSR_API_MESSAGE);
		CsrMsg.Status = STATUS_ILLEGAL_FUNCTION;
		goto Done;
	    }

#ifdef CSR_DBG
	    if (CsrSrv->DebugFlags & 2) {
		DPRINT1("CSRSS: %s Api called from thread id %p, process id %p\n",
			ServerDll->NameTable[ApiId], CsrThread->ClientId.UniqueThread,
			CsrThread->ClientId.UniqueProcess);
	    }
#endif

	    /* Assume success before capture validation and API dispatch. */
	    CsrMsg.Status = STATUS_SUCCESS;

	    /* Check if there's a capture buffer */
	    if (CsrMsg.CsrCaptureData) {
		/* Capture the arguments */
		if (!CsrpCaptureArguments(CsrThread, &CsrMsg)) {
		    /* CsrpCaptureArguments sets the return status in the message */
		    CsrMsg.Header.Type = LPC_REPLY;
		    CsrMsg.Header.TotalLength = sizeof(CSR_API_MESSAGE);
		    CsrMsg.CsrCaptureData = NULL;
		    goto Done;
		}
	    }

	    /* Validation complete, start SEH */
	    __try {
		assert(CsrThread->CsrPrivate);
		PCSR_THREAD_PRIVATE Private = CsrThread->CsrPrivate;
		assert(Private->Fiber);
		Private->ServerDll = ServerDll;
		Private->ApiId = ApiId;
		Private->CsrMsg = CsrMsg;
		ReplyMsg = &Private->CsrMsg.Header;
		assert(NtCurrentTeb()->NtTib.FiberData == CsrpMasterFiber);
		ReplyCode = RtlSwitchToFiber(Private->Fiber);
		CsrpCleanupAsyncObjForThread(Private->Fiber);
	    } __except (CsrUnhandledExceptionFilter(GetExceptionInformation())) {
		ReplyCode = CsrReplyAlreadySent;
	    }
	    if (CsrMsg.CsrCaptureData) {
		CsrpReleaseCapturedArguments(&CsrMsg);
	    }
	    CsrMsg.CsrCaptureData = NULL;
	    if (ReplyCode == CsrReplyImmediately || ReplyCode == CsrReplyDeadClient) {
		ReplyMsg->Type = LPC_REPLY;
		ReplyMsg->TotalLength = sizeof(CSR_API_MESSAGE);
	    }
	    if (ReplyCode == CsrReplyDeadClient) {
		NTSTATUS ReplyStatus = NtReplyPort(0, ReplyMsg, NULL);
		if (!NT_SUCCESS(ReplyStatus)) {
		    DPRINT1("CSRSS: Failed to reply to dead client: 0x%08x\n", ReplyStatus);
		}
		ReplyCode = CsrReplyAlreadySent;
	    }
	} else {
	    /* Ignore unknown message types */
	    DPRINT1("CSRSS: invalid port message type %d length %d, ignoring message\n",
		    CsrMsg.Header.Type, CsrMsg.Header.TotalLength);
	    ReplyCode = CsrReplyAlreadySent;
	}

    Done:
	/* Remove our extra reference */
	CsrDereferenceThread(CsrThread);

	/* Before we receive the next message, check the resumed thread list, since
	 * any APC delivery above will resume a pending thread. */
	Status = CsrpResumePendingThreads();
	if (!NT_SUCCESS(Status)) {
	    return Status;
	}

    Reply:
	if (ReplyCode == CsrReplyImmediately) {
	    Status = NtReplyWaitReceivePort(CsrSrv->CsrApiCommPort, ReplyMsg,
					    &PortContext, &CsrMsg.Header, sizeof(CsrMsg),
					    NULL);
	} else {
	    Status = NtReceivePort(CsrSrv->CsrApiCommPort, &PortContext,
				   &CsrMsg.Header, sizeof(CsrMsg), NULL);
	}
    }

    /* We're out of the loop for some reason, terminate! */
    NtTerminateThread(NtCurrentThread(), Status);
    return Status;
}

/*++
 * @name CsrpApiPortInitialize
 *
 * The CsrpApiPortInitialize routine initializes the LPC Port used for
 * communications with the Client/Server Runtime (CSR) and initializes the
 * static thread that will handle API requests.
 *
 * @param None
 *
 * @return STATUS_SUCCESS in case of success, STATUS_UNSUCCESSFUL otherwise.
 *
 * @remarks None.
 *
 *--*/
NTSTATUS CsrpApiPortInitialize(VOID)
{
    InitializeListHead(&CsrpResumedThreadList);

    /* Calculate how much space we'll need for the Port Name */
    ULONG Size = wcslen(CsrSrv->ObjectDirectoryName) * sizeof(WCHAR) +
	sizeof(CSR_PORT_NAME) + sizeof(WCHAR);

    /* Create the buffer for it */
    UNICODE_STRING CsrApiPortName;
    CsrApiPortName.Buffer = RtlAllocateHeap(RtlGetProcessHeap(), 0, Size);
    if (!CsrApiPortName.Buffer)
	return STATUS_NO_MEMORY;

    /* Setup the rest of the empty string */
    CsrApiPortName.Length = Size - sizeof(WCHAR);
    CsrApiPortName.MaximumLength = (USHORT)Size;
    _snwprintf(CsrApiPortName.Buffer,
	       CsrApiPortName.MaximumLength / sizeof(WCHAR), L"%ws\\%ws",
	       CsrSrv->ObjectDirectoryName, CSR_PORT_NAME);
    if (CsrSrv->DebugFlags & 1) {
	DPRINT1("CSRSS: Creating %wZ port and associated threads\n", &CsrApiPortName);
	DPRINT1("CSRSS: sizeof( CONNECTINFO ) == %zd  sizeof( API_MSG ) == %zd\n",
		sizeof(CSR_API_CONNECTINFO), sizeof(CSR_API_MESSAGE));
    }

    SID_IDENTIFIER_AUTHORITY LabelAuthority = { SECURITY_MANDATORY_LABEL_AUTHORITY };
    PSID UntrustedSid = NULL;
    PACL CsrApiPortSacl = NULL;
    NTSTATUS Status = RtlAllocateAndInitializeSid(&LabelAuthority, 1,
						  SECURITY_MANDATORY_UNTRUSTED_RID, 0, 0,
						  0, 0, 0, 0, 0, &UntrustedSid);
    if (!NT_SUCCESS(Status)) {
	goto Out;
    }
    ULONG SaclSize = sizeof(ACL) + sizeof(SYSTEM_MANDATORY_LABEL_ACE) +
	RtlLengthSid(UntrustedSid);
    CsrApiPortSacl = RtlAllocateHeap(RtlGetProcessHeap(), 0, SaclSize);
    if (!CsrApiPortSacl) {
	Status = STATUS_NO_MEMORY;
	goto Out;
    }
    RtlCreateAcl(CsrApiPortSacl, SaclSize, ACL_REVISION);
    RtlAddMandatoryAce(CsrApiPortSacl, ACL_REVISION, 0,
		       SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
		       SYSTEM_MANDATORY_LABEL_ACE_TYPE, UntrustedSid);
    SECURITY_DESCRIPTOR CsrApiPortSd = {};
    RtlCreateSecurityDescriptor(&CsrApiPortSd, SECURITY_DESCRIPTOR_REVISION);
    RtlSetDaclSecurityDescriptor(&CsrApiPortSd, TRUE, NULL, FALSE);
    RtlSetSaclSecurityDescriptor(&CsrApiPortSd, TRUE, CsrApiPortSacl, FALSE);

    /* Initialize the Attributes */
    OBJECT_ATTRIBUTES ObjectAttributes;
    InitializeObjectAttributes(&ObjectAttributes, &CsrApiPortName, 0, NULL,
			       &CsrApiPortSd);

    /* Create the Port Object */
    SECURITY_QUALITY_OF_SERVICE SecurityQos = {
	.Length = sizeof(SecurityQos),
	.ImpersonationLevel = SecurityImpersonation,
	.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING
    };
    Status = NtCreatePort(&CsrSrv->CsrApiPort, &CsrSrv->CsrApiCommPort,
			  &ObjectAttributes, sizeof(CSR_API_MESSAGE), &SecurityQos);
    if (!NT_SUCCESS(Status)) {
	goto Out;
    }

    /* Create the Request Thread */
    HANDLE hThread;
    CLIENT_ID ClientId;
    Status = RtlCreateUserThread(NtCurrentProcess(), NULL, TRUE, 0, 0, 0,
				 CsrpApiRequestThread, NULL,
				 &hThread, &ClientId);
    if (!NT_SUCCESS(Status)) {
	goto Out;
    }
    Status = NtResumeThread(hThread, NULL);
    if (!NT_SUCCESS(Status)) {
	NtTerminateThread(hThread, Status);
	NtClose(hThread);
	goto Out;
    }
    NtClose(hThread);

    /* Return */
Out:
    if (CsrApiPortName.Buffer) {
	RtlFreeHeap(RtlGetProcessHeap(), 0, CsrApiPortName.Buffer);
    }
    if (CsrApiPortSacl) {
	RtlFreeHeap(RtlGetProcessHeap(), 0, CsrApiPortSacl);
    }
    if (UntrustedSid) {
	RtlFreeSid(UntrustedSid);
    }
    return Status;
}

/* PUBLIC FUNCTIONS ************************************************************/

static NTSTATUS CsrpHandleHardErrorMessage(IN PCLIENT_ID ClientId,
					   IN OUT PHARDERROR_MSG HardErrorMessage)
{
    HardErrorMessage->Response = ResponseNotHandled;
    CsrpAcquireProcessLock();
    PCSR_THREAD CsrThread = CsrpLocateClientThreadByThreadId(NULL,
							     ClientId->UniqueThread);
    if (!CsrThread) {
	CsrpReleaseProcessLock();
	return STATUS_NOT_FOUND;
    }
    CsrpLockedReferenceClientThread(CsrThread);
    CsrpReleaseProcessLock();

    for (ULONG i = 0; i < CSR_SERVER_DLL_MAX; i++) {
	PCSR_SERVER_DLL ServerDll = CsrSrv->LoadedServerDll[i];
	if (ServerDll && ServerDll->HardErrorCallback) {
	    ServerDll->HardErrorCallback(CsrThread, HardErrorMessage);
	    if (HardErrorMessage->Response != ResponseNotHandled) {
		break;
	    }
	}
    }
    CsrDereferenceThread(CsrThread);
    return STATUS_SUCCESS;
}

/*++
 * @name CsrStartServer
 * @implemented NT4
 *
 * The CsrStartServer routine starts the event loop to listen for incoming
 * client connection requests. It does not return unless a fatal error has
 * occured.
 *
 * @return Error status in case of fatal errors.
 *
 * @remarks None.
 *
 *--*/
NTAPI NTSTATUS CsrStartServer(VOID)
{
    NTSTATUS Status;
    while (TRUE) {
	CLIENT_ID ClientId = {};
	ULONG MessageId = 0;
	union {
	    PORT_MESSAGE Header;
	    HARDERROR_MSG HardError;
	    DBGKM_MSG Debug;
	    UCHAR Buffer[LPC_MAX_MESSAGE_LENGTH];
	} ListenMessage = {};
	ListenMessage.Header.TotalLength = sizeof(ListenMessage);
	Status = NtListenPort(CsrSrv->CsrApiPort, &ClientId, &MessageId,
			      &ListenMessage.Header);
	if (NT_SUCCESS(Status)) {
	    PPORT_MESSAGE Message = &ListenMessage.Header;
	    ULONG MessageType = Message->Type &
		~(LPC_CONTINUATION_REQUIRED | LPC_NO_IMPERSONATE | LPC_LONG_MESSAGE);
	    if (Message->TotalLength < sizeof(PORT_MESSAGE) ||
		Message->TotalLength > LPC_MAX_MESSAGE_LENGTH) {
		DPRINT1("CSRSS: Invalid LPC message length %d\n",
			Message->TotalLength);
		continue;
	    }

	    switch (MessageType) {
	    case LPC_CONNECTION_REQUEST:
		if (Message->TotalLength == sizeof(CSR_API_CONNECTINFO)) {
		    PCSR_API_CONNECTINFO ConnectInfo =
			(PCSR_API_CONNECTINFO)ListenMessage.Buffer;
		    Status = CsrpApiHandleConnectionRequest(&ClientId, ConnectInfo);
		} else {
		    Status = NtAcceptPort(NULL, CsrSrv->CsrApiPort, 0,
					  &ClientId, FALSE, NULL, NULL, NULL);
		}
		/* The calls above should always return success unless the client
		 * canceled the connection request using NtAsyncCancel(). */
		if (!NT_SUCCESS(Status)) {
		    if (Status == STATUS_INVALID_CID) {
			DPRINT1("CSRSS: ClientId: %p.%p canceled connection request.\n",
				ClientId.UniqueProcess, ClientId.UniqueThread);
			continue;
		    }
		    assert(FALSE);
		    return Status;
		}
		break;

	    case LPC_ERROR_EVENT: {
		PHARDERROR_MSG HardError = &ListenMessage.HardError;
		if (HardError->Header.TotalLength < sizeof(HARDERROR_MSG) ||
		    MessageId == 0) {
		    DPRINT1("CSRSS: Invalid hard-error message\n");
		    continue;
		}
		CsrpHandleHardErrorMessage(&ClientId, HardError);
		Status = NtReplyExceptionPort(CsrSrv->CsrApiPort, &ClientId, MessageId,
					      (HARDERROR_RESPONSE)HardError->Response);
		if (!NT_SUCCESS(Status) && Status != STATUS_NOT_FOUND) {
		    DPRINT1("CSRSS: Failed to reply to exception message "
			    "%p.%p/%u (Status 0x%08x)\n",
			    ClientId.UniqueProcess, ClientId.UniqueThread,
			    MessageId, Status);
		}
		break;
	    }

	    case LPC_EXCEPTION:
	    case LPC_DEBUG_EVENT: {
		PDBGKM_MSG DebugMessage = &ListenMessage.Debug;
		if (DebugMessage->h.TotalLength < sizeof(DBGKM_MSG) ||
		    MessageId == 0) {
		    DPRINT1("CSRSS: Invalid debug message\n");
		    continue;
		}
		NTSTATUS ContinueStatus = DBG_EXCEPTION_NOT_HANDLED;
		if (MessageType == LPC_EXCEPTION) {
		    NTSTATUS ExceptionStatus =
			DebugMessage->Exception.ExceptionRecord.ExceptionCode;
		    CsrpAcquireProcessLock();
		    PCSR_THREAD CsrThread =
			CsrpLocateClientThreadByThreadId(NULL, ClientId.UniqueThread);
		    if (CsrThread) {
			CsrpLockedReferenceClientThread(CsrThread);
			HANDLE ProcessHandle = CsrThread->Process->ProcessHandle;
			CsrpReleaseProcessLock();

			/* Kill the process and destroy it from CSR */
			NtTerminateProcess(ProcessHandle, ExceptionStatus);
			CsrpAcquireProcessLock();
			CsrpDestroyProcess(CsrThread, ExceptionStatus);
			CsrDereferenceThread(CsrThread);
		    } else {
			CsrpReleaseProcessLock();
		    }
		    ContinueStatus = DBG_CONTINUE;
		}
		Status = NtReplyDebugPort(CsrSrv->CsrApiPort, &ClientId, MessageId,
					  ContinueStatus);
		if (!NT_SUCCESS(Status) && Status != STATUS_NOT_FOUND) {
		    DPRINT1("CSRSS: Failed to reply to debug message "
			    "%p.%p/%u (Status 0x%08x)\n",
			    ClientId.UniqueProcess, ClientId.UniqueThread,
			    MessageId, Status);
		}
		break;
	    }

	    case LPC_PORT_CLOSED:
	    case LPC_CLIENT_DIED:
		Status = CsrpHandleConnectionClose(&ClientId);
		if (!NT_SUCCESS(Status) && Status != STATUS_NOT_FOUND) {
		    assert(FALSE);
		    return Status;
		}
		break;

	    default:
		DPRINT1("CSRSS: Unexpected port message type 0x%x\n", MessageType);
		break;
	    }
	} else {
	    /* This is a fatal error. */
	    DPRINT("Csrsrv: fatal error 0x%x during NtListenPort, exiting\n", Status);
	    assert(FALSE);
	    return Status;
	}
    }
}

/*++
 * @name CsrCallServerFromServer
 * @implemented NT4
 *
 * The CsrCallServerFromServer routine calls a CSR API from within a server.
 * It avoids using LPC messages since the request isn't coming from a client.
 *
 * @param ReceiveMsg
 *        Pointer to the CSR API Message to send to the server.
 *
 * @param ReplyMsg
 *        Pointer to the CSR API Message to receive from the server.
 *
 * @return STATUS_SUCCESS in case of success, STATUS_ILLEGAL_FUNCTION
 *         if the ApiNumber is invalid, or STATUS_ACCESS_VIOLATION if there
 *         was a problem executing the API.
 *
 * @remarks None.
 *
 *--*/
NTAPI NTSTATUS CsrCallServerFromServer(IN PCSR_API_MESSAGE ReceiveMsg,
				       IN OUT PCSR_API_MESSAGE ReplyMsg)
{
    ULONG ServerId;
    PCSR_SERVER_DLL ServerDll = NULL;
    ULONG ApiId;
    CSR_REPLY_CODE ReplyCode = CsrReplyImmediately;

    /* Get the Server ID */
    ServerId = CSR_API_NUMBER_TO_SERVER_ID(ReceiveMsg->ApiNumber);

    /* Make sure that the ID is within limits, and the Server DLL loaded */
    if ((ServerId >= CSR_SERVER_DLL_MAX) ||
	(!(ServerDll = CsrSrv->LoadedServerDll[ServerId]))) {
	/* We are beyond the Maximum Server ID */
#ifdef CSR_DBG
	DPRINT1("CSRSS: %x is invalid ServerDllIndex\n", ServerId);
	if (NtCurrentPeb()->BeingDebugged)
	    DbgBreakPoint();
#endif
	ReplyMsg->Status = STATUS_ILLEGAL_FUNCTION;
	return STATUS_ILLEGAL_FUNCTION;
    } else {
	/* Get the API ID, normalized with our Base ID */
	ApiId = CSR_API_NUMBER_TO_API_ID(ReceiveMsg->ApiNumber) - ServerDll->ApiBase;

	/* Make sure that the ID is within limits */
	if (ApiId >= ServerDll->HighestApiSupported) {
	    /* We are beyond the Maximum API ID */
#ifdef CSR_DBG
	    DPRINT1("API: %d\n", ApiId);
	    DPRINT1("CSRSS: %x (%s) is invalid ApiTableIndex for %Z or is an "
		    "invalid API to call from the server.\n",
		    ApiId,
		    ((ServerDll->NameTable) && (ServerDll->NameTable[ApiId])) ?
			ServerDll->NameTable[ApiId] :
			"*** UNKNOWN ***",
		    &ServerDll->Name);
	    if (NtCurrentPeb()->BeingDebugged)
		DbgBreakPoint();
#endif
	    ReplyMsg->Status = STATUS_ILLEGAL_FUNCTION;
	    return STATUS_ILLEGAL_FUNCTION;
	}
    }

#ifdef CSR_DBG
    if (CsrSrv->DebugFlags & 2) {
	DPRINT1("CSRSS: %s Api Request received from server process\n",
		ServerDll->NameTable[ApiId]);
    }
#endif

    /* Validation complete, start SEH */
    __try {
	/* Call the API, get the reply code and return the result */
	ReplyMsg->Status = ServerDll->DispatchTable[ApiId](NULL, ReceiveMsg, &ReplyCode);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
	/* If we got an exception, return access violation */
	ReplyMsg->Status = STATUS_ACCESS_VIOLATION;
    }

    /* Return success */
    return STATUS_SUCCESS;
}

/*++
 * @name CsrQueryApiPort
 * @implemented NT4
 *
 * The CsrQueryApiPort routine returns a handle to the CSR API LPC port.
 *
 * @param None.
 *
 * @return A handle to the port.
 *
 * @remarks None.
 *
 *--*/
NTAPI LOCAL_HANDLE CsrQueryApiPort(VOID)
{
    return CsrSrv->CsrApiCommPort;
}

/*++
 * @name CsrValidateMessageBuffer
 * @implemented NT5.1
 *
 * The CsrValidateMessageBuffer routine validates a captured message buffer
 * present in the CSR Api Message
 *
 * @param ApiMessage
 *        Pointer to the CSR API Message containing the CSR Capture Buffer.
 *
 * @param Buffer
 *        Pointer to the message buffer to validate.
 *
 * @param ElementCount
 *        Number of elements contained in the message buffer.
 *
 * @param ElementSize
 *        Size of each element.
 *
 * @return TRUE if validation succeeded, FALSE otherwise.
 *
 * @remarks None.
 *
 *--*/
NTAPI BOOLEAN CsrValidateMessageBuffer(IN PCSR_API_MESSAGE ApiMessage, IN PVOID *Buffer,
				       IN ULONG ElementCount, IN ULONG ElementSize)
{
    PCSR_CAPTURE_BUFFER CaptureBuffer = ApiMessage->CsrCaptureData;
    SIZE_T BufferDistance = (ULONG_PTR)Buffer - (ULONG_PTR)ApiMessage;
    ULONG PointerCount;
    PULONG_PTR OffsetPointer;

    /*
     * Check whether we have a valid buffer pointer, elements
     * of non-trivial size and that we don't overflow.
     */
    if (!Buffer || ElementSize == 0 ||
	(ULONGLONG)ElementCount * ElementSize > (ULONGLONG)MAXULONG) {
	return FALSE;
    }

    /* Check if didn't get a buffer and there aren't any arguments to check */
    // if (!*Buffer && (ElementCount * ElementSize == 0))
    if (!*Buffer && ElementCount == 0) // Here ElementSize != 0 therefore only
				       // ElementCount can be == 0
	return TRUE;

    /* Check if we have no capture buffer */
    if (!CaptureBuffer) {
	return FALSE;
    }

    /* Make sure that there is still space left in the capture buffer */
    if ((CaptureBuffer->Size - (ULONG_PTR)*Buffer + (ULONG_PTR)CaptureBuffer) >=
	(ElementCount * ElementSize)) {
	/* Perform the validation test */
	PointerCount = CaptureBuffer->PointerCount;
	OffsetPointer = CaptureBuffer->PointerOffsetsArray;
	while (PointerCount--) {
	    /*
	     * Find in the array, the pointer offset (from the
	     * API message) that corresponds to the buffer.
	     */
	    if (*OffsetPointer == BufferDistance) {
		return TRUE;
	    }
	    ++OffsetPointer;
	}
    }

    /* Failure */
#ifdef CSR_DBG
    DPRINT1("CSRSRV: Bad message buffer %p\n", ApiMessage);
    if (NtCurrentPeb()->BeingDebugged)
	DbgBreakPoint();
#endif
    return FALSE;
}

/*++
 * @name CsrValidateMessageString
 * @implemented NT5.1
 *
 * The CsrValidateMessageString validates a captured Wide-Character String
 * present in a CSR API Message.
 *
 * @param ApiMessage
 *        Pointer to the CSR API Message containing the CSR Capture Buffer.
 *
 * @param MessageString
 *        Pointer to the buffer containing the string to validate.
 *
 * @return TRUE if validation succeeded, FALSE otherwise.
 *
 * @remarks None.
 *
 *--*/
NTAPI BOOLEAN CsrValidateMessageString(IN PCSR_API_MESSAGE ApiMessage,
				       IN PWSTR *MessageString)
{
    if (MessageString) {
	return CsrValidateMessageBuffer(ApiMessage, (PVOID *)MessageString,
					wcslen(*MessageString) + 1, sizeof(WCHAR));
    } else {
	return FALSE;
    }
}

/* EOF */
