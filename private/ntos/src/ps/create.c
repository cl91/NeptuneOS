#include "ke.h"
#include "ntexapi.h"
#include "psp.h"
#include <wdmsvc.h>

extern VIRT_ADDR_SPACE MiNtosVaddrSpace;

#define PEB_RESERVE	(16 * PAGE_SIZE)
#define PEB_COMMIT	(PAGE_SIZE)

#ifndef _WIN64
AVL_TREE PspCidMap;

/* splitmix32 algorithm that hashes the global handle to a 18-bit value */
FORCEINLINE ULONG PspCidHashFunction(ULONG x)
{
    x += 0x9e3779b9UL;
    x = (x ^ (x >> 16)) * 0x85ebca6bUL;
    x = (x ^ (x >> 13)) * 0xc2b2ae35UL;
    x ^= (x >> 16);
    return x & ((1UL << seL4_GuardBits) - 1);
}

static GLOBAL_HANDLE PspGenerateCid(IN POBJECT Object,
				    OUT PAVL_NODE *Parent)
{
    ULONG Offset = OBJECT_TO_GLOBAL_HANDLE(Object) >> EX_POOL_BLOCK_SHIFT;
    ULONG Cid = PspCidHashFunction(Offset);
    /* Make sure Cid is not zero */
    while (!Cid) {
	Cid = PspCidHashFunction(++Offset);
    }
    /* Retry if collision is detected */
    while ((*Parent = AvlTreeFindNodeOrParent(&PspCidMap, Cid)) &&
	   ((*Parent)->Key == Cid)) {
        Offset += 0x9E3779B9UL;  // perturb and rehash
        Cid = PspCidHashFunction(Offset);
    }
    return Cid;
}

#define PSP_GET_CID(Obj)					\
    if (Obj->CidMapNode.Key) {					\
	assert(Obj->CidMapNode.Key < (1UL << seL4_GuardBits));	\
	return Obj->CidMapNode.Key << EX_POOL_BLOCK_SHIFT;	\
    }								\
    PAVL_NODE Parent = NULL;					\
    GLOBAL_HANDLE Cid = PspGenerateCid(Obj, &Parent);		\
    Obj->CidMapNode.Key = Cid;					\
    assert(Cid);						\
    assert(!Parent || Parent->Key != Cid);			\
    AvlTreeInsertNode(&PspCidMap, Parent, &Obj->CidMapNode);	\
    return Cid << EX_POOL_BLOCK_SHIFT

GLOBAL_HANDLE PsGetProcessId(IN PPROCESS Process)
{
    PSP_GET_CID(Process);
}

GLOBAL_HANDLE PsGetThreadId(IN PTHREAD Thread)
{
    PSP_GET_CID(Thread);
}
#endif

static NTSTATUS PspConfigureThread(IN MWORD Tcb,
				   IN MWORD FaultHandler,
				   IN PCNODE CNode,
				   IN PVIRT_ADDR_SPACE VaddrSpace,
				   IN PPAGING_STRUCTURE IpcPage,
				   IN MWORD GuardValue)
{
    assert(CNode != NULL);
    assert(VaddrSpace != NULL);
    assert(IpcPage != NULL);
    ULONG Radix = GuardValue ? THREAD_OUTER_CNODE_LOG2SIZE + THREAD_INNER_CNODE_LOG2SIZE :
	CNode->Log2Size;
    seL4_CNode_CapData_t CapData = seL4_CNode_CapData_new(GuardValue, MWORD_BITS - Radix);
    int Error = seL4_TCB_Configure(Tcb, FaultHandler, CNode->TreeNode.Cap, CapData.words[0],
				   VaddrSpace->VSpaceCap, 0, IpcPage->AvlNode.Key,
				   IpcPage->TreeNode.Cap);

    if (Error != seL4_NoError) {
	return SEL4_ERROR(Error);
    }

    return STATUS_SUCCESS;
}

NTSTATUS PsSetThreadPriority(IN PTHREAD Thread,
			     IN THREAD_PRIORITY Priority)
{
    RET_ERR(KeSetThreadPriority(Thread->TreeNode.Cap, Priority));
    Thread->CurrentPriority = Priority;
    return STATUS_SUCCESS;
}

NTSTATUS PsSetSystemThreadPriority(IN PSYSTEM_THREAD Thread,
				   IN THREAD_PRIORITY Priority)
{
    RET_ERR(KeSetThreadPriority(Thread->TreeNode.Cap, Priority));
    Thread->CurrentPriority = Priority;
    return STATUS_SUCCESS;
}

static NTSTATUS PspResumeThread(IN MWORD ThreadCap)
{
    assert(ThreadCap != 0);
    int Error = seL4_TCB_Resume(ThreadCap);

    if (Error != 0) {
	DbgTrace("seL4_TCB_Resume failed for thread cap 0x%zx with error %d\n",
		 ThreadCap, Error);
	return SEL4_ERROR(Error);
    }

    return STATUS_SUCCESS;
}

NTSTATUS PsResumeThread(IN PTHREAD Thread)
{
    assert(Thread != NULL);
    return PspResumeThread(Thread->TreeNode.Cap);
}

NTSTATUS PsResumeSystemThread(IN PSYSTEM_THREAD Thread)
{
    assert(Thread != NULL);
    return PspResumeThread(Thread->TreeNode.Cap);
}

/*
 * Startup function for system threads. This is the common entry point for
 * all system threads. We simply set the seL4 IPC buffer and branch to the
 * supplied thread entry point.
 *
 * The thread entrypoint should never return. On debug build we assert if
 * it did.
 */
VOID PspSystemThreadStartup(IN seL4_IPCBuffer *IpcBuffer,
			    IN PSYSTEM_THREAD_ENTRY EntryPoint)
{
    __sel4_ipc_buffer = IpcBuffer;
    EntryPoint();
    DbgTrace("ERROR: System thread entry point %p returned. Current stack pointer is %p\n",
	     EntryPoint, __builtin_frame_address(0));
    assert(FALSE);
    while (TRUE) ;
}

NTSTATUS PsCreateSystemThread(IN PSYSTEM_THREAD Thread,
			      IN PCSTR DebugName,
			      IN PSYSTEM_THREAD_ENTRY EntryPoint,
			      IN BOOLEAN Suspended)
{
    extern CNODE MiNtosCNode;
    assert(Thread != NULL);

    PUNTYPED TcbUntyped = NULL;
    MWORD StackStart = 0;

    NTSTATUS Status;
    IF_ERR_GOTO(Fail, Status, MmRequestUntyped(seL4_TCBBits, &TcbUntyped));
    assert(TcbUntyped->TreeNode.CNode == &MiNtosCNode);
    MmInitializeCapTreeNode(&Thread->TreeNode, CAP_TREE_NODE_TCB,
			    0, &MiNtosCNode, NULL);
    Status = MmRetypeIntoObject(TcbUntyped, seL4_TCBObject,
				seL4_TCBBits, &Thread->TreeNode);
    if (!NT_SUCCESS(Status)) {
	MmUninitializeCapTreeNode(&Thread->TreeNode);
	MmReleaseUntyped(TcbUntyped);
	goto Fail;
    }

    assert(DebugName != NULL);
    assert(DebugName[0] != '\0');
#ifdef CONFIG_DEBUG_BUILD
    seL4_DebugNameThread(Thread->TreeNode.Cap, DebugName);
#endif
    Thread->DebugName = DebugName;
    Thread->EntryPoint = EntryPoint;

    /* See comments in mm.h for the organization of the system thread subregions. */
    StackStart = MmFindAndMarkUncommittedSubregion(PspSystemThreadRegionVad);
    if (!StackStart) {
	Status = STATUS_INSUFFICIENT_RESOURCES;
	goto Fail;
    }
    IF_ERR_GOTO(Fail, Status, MmCommitOwnedMemory(StackStart,
						  SYSTEM_THREAD_STACK_COMMIT,
						  MM_RIGHTS_RW, FALSE));
    Thread->StackTop = (PVOID)(StackStart + SYSTEM_THREAD_STACK_COMMIT);

    MWORD IpcBuffer = StackStart + SYSTEM_THREAD_IPC_OFFSET;
    IF_ERR_GOTO(Fail, Status, MmCommitOwnedMemory(IpcBuffer, PAGE_SIZE,
						  MM_RIGHTS_RW, FALSE));
    PPAGING_STRUCTURE IpcBufferPage = MmQueryPage(IpcBuffer);
    assert(IpcBufferPage != NULL);
    assert(IpcBufferPage->AvlNode.Key == IpcBuffer);
    IF_ERR_GOTO(Fail, Status, KeEnableSystemThreadFaultHandler(Thread));
    IF_ERR_GOTO(Fail, Status, PspConfigureThread(Thread->TreeNode.Cap,
						 Thread->FaultEndpoint->TreeNode.Cap,
						 &MiNtosCNode,
						 &MiNtosVaddrSpace,
						 IpcBufferPage,
						 0));
    Thread->IpcBuffer = (PVOID)IpcBuffer;

    PspAllocateArrayEx(TlsBase, CHAR, NTOS_TLS_AREA_SIZE,
		       {
			   Status = STATUS_NO_MEMORY;
			   goto Fail;
		       });
    Thread->TlsBase = TlsBase + NTOS_TLS_AREA_SIZE - sizeof(ULONGLONG);
    *((PPVOID)(Thread->TlsBase)) = Thread->TlsBase;

    THREAD_CONTEXT Context;
    memset(&Context, 0, sizeof(THREAD_CONTEXT));
    PspInitializeSystemThreadContext(Thread, &Context, EntryPoint);
    IF_ERR_GOTO(Fail, Status, KeSetThreadContext(Thread->TreeNode.Cap, &Context));
    IF_ERR_GOTO(Fail, Status, KeSetThreadPriority(Thread->TreeNode.Cap, PASSIVE_LEVEL));
    IF_ERR_GOTO(Fail, Status, KeDisableFpuForThread(Thread->TreeNode.Cap));
    Thread->CurrentPriority = PASSIVE_LEVEL;
    if (!Suspended) {
	IF_ERR_GOTO(Fail, Status, PspResumeThread(Thread->TreeNode.Cap));
    }

    return STATUS_SUCCESS;

Fail:
    if (StackStart) {
	MmUnmapServerRegion(StackStart);
    }
    if (Thread->TreeNode.Cap) {
	MmCapTreeDeleteNode(&Thread->TreeNode);
    }
    return Status;
}

static inline NTSTATUS PspSetThreadDebugName(IN PTHREAD Thread)
{
    assert(Thread);
    char NameBuf[seL4_MsgMaxLength * sizeof(MWORD)];
    /* We use the thread object addr to distinguish threads. */
    snprintf(NameBuf, sizeof(NameBuf), "%s|%p",
	     KEDBG_THREAD_TO_FILENAME(Thread), Thread);
    PCSTR DebugName = RtlDuplicateString(NameBuf, NTOS_PS_TAG);
    if (DebugName == NULL) {
	return STATUS_NO_MEMORY;
    }
    Thread->DebugName = DebugName;
#ifdef CONFIG_DEBUG_BUILD
    seL4_DebugNameThread(Thread->TreeNode.Cap, Thread->DebugName);
#endif
    return STATUS_SUCCESS;
}

static NTSTATUS PspMapSharedRegion(IN PPROCESS ClientProcess,
				   IN PMMVAD ServerVad,
				   IN OPTIONAL PMMVAD ClientVad,
				   IN MWORD InitialCommitSize,
				   IN MWORD InitialCommitOffset,
				   IN BOOLEAN ClientReadOnly,
				   OUT MWORD *pServerAddr,
				   OUT MWORD *pClientAddr)
{
    assert(ServerVad);
    assert(ServerVad->Flags.BitmapManaged);
    MWORD ServerAddr = MmFindAndMarkUncommittedSubregion(ServerVad);
    if (!ServerAddr) {
	return STATUS_INSUFFICIENT_RESOURCES;
    }
    MWORD ReserveSize = 1ULL << ServerVad->CommitmentStatus.LowZeroBits;
    assert(InitialCommitSize + InitialCommitOffset < ReserveSize);
    BOOLEAN DeleteClientVad = FALSE;
    NTSTATUS Status = STATUS_SUCCESS;
    MWORD ClientAddr = 0;
    if (ClientVad) {
	ClientAddr = MmFindAndMarkUncommittedSubregion(ClientVad);
	if (!ClientAddr) {
	    Status = STATUS_INSUFFICIENT_RESOURCES;
	    goto Fail;
	}
    } else {
	MWORD Flags = MEM_RESERVE_MIRRORED_MEMORY;
	if (ClientReadOnly) {
	    Flags |= MEM_RESERVE_READ_ONLY;
	}
	IF_ERR_GOTO(Fail, Status, MmReserveVirtualMemoryEx(&ClientProcess->VSpace,
							   USER_IMAGE_REGION_START,
							   USER_ADDRESS_END, ReserveSize,
							   0, 0, Flags, &ClientVad));
	DeleteClientVad = TRUE;
	MmRegisterMirroredMemory(ClientVad, &MiNtosVaddrSpace, ReserveSize, MmCached);
	ClientAddr = ClientVad->AvlNode.Key;
    }
    assert(ClientVad != NULL);
    assert(ClientAddr != 0);

    IF_ERR_GOTO(Fail, Status, MmCommitOwnedMemory(ServerAddr + InitialCommitOffset,
						  InitialCommitSize, MM_RIGHTS_RW, FALSE));
    IF_ERR_GOTO(Fail, Status, MmMapMirroredMemory(&MiNtosVaddrSpace,
						  ServerAddr + InitialCommitOffset,
						  &ClientProcess->VSpace,
						  ClientAddr + InitialCommitOffset,
						  InitialCommitSize,
						  ClientReadOnly ? MM_RIGHTS_RO : MM_RIGHTS_RW,
						  MM_ATTRIBUTES_DEFAULT, FALSE));

    *pServerAddr = ServerAddr + InitialCommitOffset;
    *pClientAddr = ClientAddr + InitialCommitOffset;
    return STATUS_SUCCESS;
Fail:
    if (DeleteClientVad) {
	MmDeleteVad(ClientVad);
    }
    MmUnmapServerRegion(ServerAddr);
    return Status;
}

static NTSTATUS PspCopyString(IN PCHAR Dest,
			      IN ULONG BufferSize,
			      IN PCSTR String)
{
    assert(Dest);
    assert(BufferSize);
    assert(String);
    SIZE_T Length = strlen(String);
    if (Length == 0) {
	return STATUS_INVALID_PARAMETER;
    }
    if (BufferSize < (Length + 1)) {
	return STATUS_BUFFER_TOO_SMALL;
    }
    memcpy(Dest, String, Length+1); /* trailing '\0' */
    return STATUS_SUCCESS;
}

NTSTATUS PspThreadObjectCreateProc(IN POBJECT Object,
				   IN PVOID CreaCtx)
{
    PTHREAD Thread = (PTHREAD) Object;
    PTHREAD_CREATION_CONTEXT Ctx = (PTHREAD_CREATION_CONTEXT)CreaCtx;
    PPROCESS Process = Ctx->Process;
    assert(Ctx != NULL);
    Thread->IsrThread = Ctx->IsrThread;
    Thread->DpcThread = Ctx->DpcThread;

    /* Unless you are creating the initial thread of a process, you must specify
     * the thread context */
    assert(!Process->Initialized || Ctx->Context != NULL);

    if (Ctx->InitialTeb &&
	(!Ctx->InitialTeb->StackBase || !Ctx->InitialTeb->StackLimit ||
	 !Ctx->InitialTeb->AllocatedStackBase ||
	 !IS_PAGE_ALIGNED(Ctx->InitialTeb->AllocatedStackBase) ||
	 !IS_PAGE_ALIGNED(Ctx->InitialTeb->StackBase) ||
	 !IS_PAGE_ALIGNED(Ctx->InitialTeb->StackLimit) ||
	 /* Stack reserve must be at least stack commit */
	 Ctx->InitialTeb->AllocatedStackBase > Ctx->InitialTeb->StackLimit ||
	 /* Stack commitment cannot be zero */
	 Ctx->InitialTeb->StackLimit >= Ctx->InitialTeb->StackBase)) {
	return STATUS_INVALID_PARAMETER;
    }

    PUNTYPED TcbUntyped = NULL;
    RET_ERR(MmRequestUntyped(seL4_TCBBits, &TcbUntyped));

    assert(TcbUntyped->TreeNode.CNode != NULL);
    MmInitializeCapTreeNode(&Thread->TreeNode, CAP_TREE_NODE_TCB,
			    0, TcbUntyped->TreeNode.CNode, NULL);
    RET_ERR_EX(MmRetypeIntoObject(TcbUntyped, seL4_TCBObject,
				  seL4_TCBBits, &Thread->TreeNode),
	       MmReleaseUntyped(TcbUntyped));

    RET_ERR(MmCreateCNode(THREAD_OUTER_CNODE_LOG2SIZE, NULL, &Thread->CSpace));
    /* Copy the process shared CNode into the zeroth slot of the thread private CNode.
     * Note we don't track the cap tree derivation of this cap in a CAP_TREE_NODE, since
     * it is only used as a pointer into the process-wide shared CNode. Deleting the
     * thread-private CNode itself will automatically revoke this cap (and every other
     * cap in the thread-private CNode). */
    RET_ERR(MmCopyCap(Thread->CSpace, 0, Process->SharedCNode->TreeNode.CNode,
		      Process->SharedCNode->TreeNode.Cap, seL4_AllRights));

    Thread->Process = Process;
    ObReferenceObjectByPointer(Process);
    InitializeListHead(&Thread->ThreadListEntry);
    InitializeListHead(&Thread->PendingIrpList);
    InitializeListHead(&Thread->QueuedApcList);
    InitializeListHead(&Thread->TimerApcList);
    InitializeListHead(&Thread->LpcConnectionList);

    Thread->InitialThread = !Process->Initialized;
    InsertTailList(&Process->ThreadList, &Thread->ThreadListEntry);

    RET_ERR(KeAllocateDefaultAsyncContext(Thread));

    RET_ERR(PspSetThreadDebugName(Thread));

    /* Allocate and map the IPC buffer page */
    assert(Process->IpcRegionVad);
    RET_ERR(PspMapSharedRegion(Process, PspClientRegionServerVad, Process->IpcRegionVad,
			       PAGE_SIZE, 0, FALSE, &Thread->IpcBufferServerAddr,
			       &Thread->IpcBufferClientAddr));
    assert(Thread->IpcBufferServerAddr);
    assert(Thread->IpcBufferClientAddr);

    PPAGING_STRUCTURE IpcBufferClientPage = MmQueryPageEx(&Process->VSpace,
							  Thread->IpcBufferClientAddr,
							  FALSE);
    assert(IpcBufferClientPage != NULL);
    assert(IpcBufferClientPage->AvlNode.Key == Thread->IpcBufferClientAddr);
    RET_ERR(KeEnableThreadFaultHandler(Thread));
    /* Note the TCB cap is in the NT Executive CSpace while the fault handler cap is
     * in the client thread's CSpace. */
    MWORD FaultHandlerCap = PsThreadCNodeIndexToGuardedCap(Thread->FaultEndpoint->TreeNode.Cap,
							   0, Thread);
    RET_ERR(PspConfigureThread(Thread->TreeNode.Cap, FaultHandlerCap,
			       Thread->CSpace, &Process->VSpace, IpcBufferClientPage,
			       PsGetThreadId(Thread) >> EX_POOL_BLOCK_SHIFT));

    /* Allocate the subsystem-independent Thread Information Block for the client */
    RET_ERR(MmCommitOwnedMemory(Thread->IpcBufferServerAddr + NT_TIB_OFFSET,
				NT_TIB_COMMIT, MM_RIGHTS_RW, FALSE));
    RET_ERR(MmMapMirroredMemory(&MiNtosVaddrSpace,
				Thread->IpcBufferServerAddr + NT_TIB_OFFSET,
				&Process->VSpace,
				Thread->IpcBufferClientAddr + NT_TIB_OFFSET,
				NT_TIB_COMMIT, MM_RIGHTS_RW,
				MM_ATTRIBUTES_DEFAULT, FALSE));

    if (Ctx->InitialTeb == NULL) {
	PIMAGE_SECTION_OBJECT ImageSectionObject = Process->ImageSection->ImageSectionObject;
	ULONG StackReserve = ImageSectionObject->ImageInformation.MaximumStackSize;
	if (StackReserve < PAGE_SIZE) {
	    StackReserve = PAGE_SIZE;
	}
	ULONG StackCommit = ImageSectionObject->ImageInformation.CommittedStackSize;
	if (StackCommit < PAGE_SIZE) {
	    StackCommit = PAGE_SIZE;
	}
	if (StackCommit > StackReserve) {
	    StackCommit = StackReserve;
	}
	PMMVAD StackVad = NULL;
	RET_ERR(MmReserveVirtualMemoryEx(&Process->VSpace, THREAD_STACK_START,
					 HIGHEST_USER_ADDRESS, StackReserve, 0, 0,
					 MEM_RESERVE_OWNED_MEMORY | MEM_RESERVE_LARGE_PAGES
					 | MEM_COMMIT_ON_DEMAND, &StackVad));
	assert(StackVad != NULL);
	Thread->InitInfo.StackTop = StackVad->AvlNode.Key + StackVad->WindowSize;
	Thread->InitInfo.StackReserve = StackReserve;
	RET_ERR_EX(MmCommitVirtualMemoryEx(&Process->VSpace,
					   Thread->InitInfo.StackTop - StackCommit,
					   StackCommit),
		   MmDeleteVad(StackVad));
    } else {
	Thread->InitInfo.StackTop = (MWORD)Ctx->InitialTeb->StackBase;
	Thread->InitInfo.StackReserve =
	    Ctx->InitialTeb->StackBase - Ctx->InitialTeb->AllocatedStackBase;
    }

    /* Note that this is the initial thread context immediately after a new thread
     * starts running (ie. immediately after LdrInitializeThunk is jumped into),
     * not to be confused with the initial context specified in Ctx->Context.
     * The latter is the thread context that ntdll will load once it has finished
     * thread initialization. */
    THREAD_CONTEXT Context;
    memset(&Context, 0, sizeof(THREAD_CONTEXT));
    PspInitializeThreadContext(Thread, &Context);
    RET_ERR(KeSetThreadContext(Thread->TreeNode.Cap, &Context));
    RET_ERR(KeSetThreadPriority(Thread->TreeNode.Cap, PASSIVE_LEVEL));
    /* Thread->InitInfo.Context is initialized as zero so if the caller
     * did not supply Ctx->Context we simply leave Context as zero. */
    if (Ctx->Context != NULL) {
	Thread->InitInfo.Context = *(Ctx->Context);
    }
    Thread->CurrentPriority = PASSIVE_LEVEL;
    RET_ERR(KeEnableSystemServices(Thread));
    if (Process->InitInfo.DriverProcess && !Thread->IsrThread) {
	RET_ERR(KeEnableWdmServices(Thread));
    }

    Thread->InitInfo.ClientId = PsGetClientId(Thread);
    if (Thread->InitialThread) {
	/* Populate the process init info used by ntdll on process startup */
	Process->InitInfo.ThreadInitInfo = Thread->InitInfo;
	PNTDLL_PROCESS_INIT_INFO InitInfo = (PVOID)Thread->IpcBufferServerAddr;
	*InitInfo = Process->InitInfo;

	PSECTION ImageSection = Process->ImageSection;
	assert(ImageSection);
	assert(ImageSection->ImageSectionObject);
	PIO_FILE_CONTROL_BLOCK Fcb = ImageSection->ImageSectionObject->Fcb;
	assert(Fcb);
	assert(Fcb->FileName);
	RET_ERR(PspCopyString(InitInfo->ImageName,
			      INIT_INFO_IMAGE_NAME_SIZE, Fcb->FileName));
	RET_ERR(PspCopyString(InitInfo->NtdllPath,
			      INIT_INFO_NTDLL_PATH_SIZE, NTDLL_PATH));
	if (Ctx->DriverObject) {
	    RET_ERR(PspCopyString(InitInfo->DriverInitInfo.ServicePath,
				  INIT_INFO_SERVICE_PATH_SIZE,
				  Ctx->DriverObject->DriverRegistryPath));
	}
    } else {
	/* Populate the thread init info used by ntdll on process startup */
	*((PNTDLL_THREAD_INIT_INFO)Thread->IpcBufferServerAddr) = Thread->InitInfo;
    }

    /* Map the stack top and write the parameter for LdrInitializeThunk. */
    MWORD *Params = NULL;
    RET_ERR(MmTryCommitWindowRW(&Process->VSpace,
				Thread->InitInfo.StackTop - PAGE_SIZE, PAGE_SIZE));
    RET_ERR(MmMapUserBuffer(&Process->VSpace, Thread->InitInfo.StackTop - GCC_STACK_ALIGNMENT,
			    GCC_STACK_ALIGNMENT, (PPVOID)&Params));
    assert(Params);
    RtlZeroMemory(Params, GCC_STACK_ALIGNMENT);
    Params[0] = Thread->IpcBufferClientAddr + NT_TIB_OFFSET;
    MmUnmapServerRegion((MWORD)Params);

    /* Record the creation time before making the thread runnable so that it
     * cannot observe an uninitialized timestamp. */
    Thread->CreateTime.QuadPart = KeQuerySystemTime().SystemTime;
    if (!Ctx->CreateSuspended) {
	RET_ERR(PspResumeThread(Thread->TreeNode.Cap));
    }

    if (Thread->InitialThread) {
	assert(!Process->Initialized);
	Process->Initialized = TRUE;
    }

    return STATUS_SUCCESS;
}

NTSTATUS PsRequestThreadPrivateCNode(IN PTHREAD Thread,
				     OUT PCNODE *CNode)
{
    *CNode = NULL;
    ULONG OuterCNodeSize = 1UL << THREAD_OUTER_CNODE_LOG2SIZE;
    if (!Thread->PrivateCNodes) {
	Thread->PrivateCNodes = ExAllocatePoolWithTag(sizeof(PVOID) * OuterCNodeSize,
						      NTOS_PS_TAG);
	if (!Thread->PrivateCNodes) {
	    return STATUS_NO_MEMORY;
	}
    }
    for (ULONG i = 1; i < OuterCNodeSize; i++) {
	if (Thread->PrivateCNodes[i] != NULL &&
	    !MmCNodeIsFull(Thread->PrivateCNodes[i])) {
	    *CNode = Thread->PrivateCNodes[i];
	    return STATUS_SUCCESS;
	}
    }

    PCNODE NewCNode = NULL;
    RET_ERR(MmCreateCNode(THREAD_INNER_CNODE_LOG2SIZE, Thread->CSpace, &NewCNode));

    /* The CNode cap was allocated in Thread->CSpace, so its cap index is the
     * outer CNode index expected by PsThreadCNodeIndexToGuardedCap. */
    MWORD OuterIndex = NewCNode->TreeNode.Cap;
    assert(OuterIndex > 0);
    assert(OuterIndex < OuterCNodeSize);
    assert(Thread->PrivateCNodes[OuterIndex] == NULL);

    /* We copy the cap to this CNode to the zeroth slot of this CNode, so client
     * can call seL4_SaveCaller and save the reply cap into it. Of course, client
     * is now granted the full rights to this CNode and can, for instance, delete
     * slots in it or revoke the entire CNode. This is considered OK because we
     * only put reply caps into these CNodes. */
    NTSTATUS Status = MmCopyCap(NewCNode, 0, NewCNode->TreeNode.CNode,
				NewCNode->TreeNode.Cap, seL4_AllRights);
    /* This should always succeed. */
    if (!NT_SUCCESS(Status)) {
	assert(FALSE);
	MmDeleteCNode(NewCNode);
	return Status;
    }
    Thread->PrivateCNodes[OuterIndex] = NewCNode;
    *CNode = NewCNode;
    return STATUS_SUCCESS;
}

/*
 * Reserve and commit a coroutine stack for the driver process. Drivers can have
 * many coroutine stacks, each of which has 4 pages of reserved space, and the
 * middle two pages are committed. The first and last page are left as uncommitted
 * such that a stack overflow or underflow will trigger an exception.
 */
NTSTATUS PsMapDriverCoroutineStack(IN PPROCESS Process,
				   OUT MWORD *pStackTop)
{
    assert(Process != NULL);
    assert(pStackTop != NULL);

    PMMVAD Vad = NULL;
    RET_ERR(MmReserveVirtualMemoryEx(&Process->VSpace, USER_IMAGE_REGION_START,
				     USER_ADDRESS_END, DRIVER_COROUTINE_STACK_RESERVE,
				     0, 0, MEM_RESERVE_OWNED_MEMORY, &Vad));
    assert(Vad != NULL);
    RET_ERR(MmCommitVirtualMemoryEx(&Process->VSpace,
				    Vad->AvlNode.Key + DRIVER_COROUTINE_STACK_GUARD,
				    DRIVER_COROUTINE_STACK_COMMIT));
    *pStackTop = Vad->AvlNode.Key + DRIVER_COROUTINE_STACK_GUARD + DRIVER_COROUTINE_STACK_COMMIT;
    return STATUS_SUCCESS;
}

NTSTATUS PspProcessObjectCreateProc(IN POBJECT Object,
				    IN PVOID CreaCtx)
{
    PPROCESS Process = (PPROCESS)Object;
    assert(Process);
    PPROCESS_CREATION_CONTEXT Ctx = (PPROCESS_CREATION_CONTEXT)CreaCtx;
    assert(Ctx);
    PSECTION Section = Ctx->ImageSection;
    assert(Section);
    PIO_DRIVER_OBJECT DriverObject = Ctx->DriverObject;

    /* Section must be an image section */
    if (!Section->Flags.Image) {
	return STATUS_INVALID_PARAMETER;
    }
    BOOLEAN PeImage = Section->ImageSectionObject->Type == PeImageSection;

    ObReferenceObjectByPointer(Section);
    Process->ImageSection = Section;
    KeInitializeDispatcherHeader(&Process->Header, NotificationEvent, 1);

    RET_ERR(MmCreateCNode(THREAD_INNER_CNODE_LOG2SIZE, NULL, &Process->SharedCNode));
    RET_ERR(MmCreateVSpace(&Process->VSpace));
    /* Reserve the memory before THREAD_STACK_START so we can catch stack underflow. */
    RET_ERR(MmReserveVirtualMemoryEx(&Process->VSpace, 0, THREAD_STACK_START,
				     THREAD_STACK_START, 0, 0,
				     MEM_RESERVE_NO_ACCESS, NULL));

    InitializeListHead(&Process->ThreadList);
    InitializeListHead(&Process->ProcessListEntry);
    InitializeListHead(&Process->PortObjectList);
    ObInitializeHandleTable(&Process->HandleTable);

    /* Assign an ASID for the virtual address space just created */
    RET_ERR(MmAssignASID(&Process->VSpace));

    if (PeImage) {
	MWORD NtdllBase = 0;
	MWORD NtdllViewSize = 0;
	RET_ERR(MmMapViewOfSection(&Process->VSpace, PspSystemDllSection,
				   &NtdllBase, NULL, &NtdllViewSize, 0, 0,
				   ViewShare, 0, TRUE));
	assert(NtdllBase != 0);
	assert(NtdllViewSize != 0);
	Process->InitInfo.NtdllViewBase = NtdllBase;
	Process->InitInfo.NtdllViewSize = NtdllViewSize;
    }

    MWORD ImageBaseAddress = 0;
    MWORD ImageVirtualSize = 0;
    RET_ERR(MmMapViewOfSection(&Process->VSpace, Section,
			       &ImageBaseAddress, NULL, &ImageVirtualSize,
			       0, 0, ViewUnmap, 0, TRUE));
    assert(ImageBaseAddress != 0);
    assert(ImageVirtualSize != 0);
    Process->InitInfo.ImageBase = ImageBaseAddress;
    Process->ImageVirtualSize = ImageVirtualSize;
    PSECTION TransferTarget = PeImage ? PspSystemDllSection : Section;
    Process->UserExceptionDispatcher =
	(MWORD)TransferTarget->ImageSectionObject->ImageInformation.TransferAddress;
    assert(Process->UserExceptionDispatcher);

    if (DriverObject != NULL) {
	Process->InitInfo.DriverProcess = TRUE;
    }

    /* Reserve and commit the loader private heap */
    PMMVAD LoaderHeapVad = NULL;
    RET_ERR(MmReserveVirtualMemoryEx(&Process->VSpace, USER_IMAGE_REGION_START,
				     USER_ADDRESS_END, NTDLL_LOADER_HEAP_RESERVE, 0, 0,
				     MEM_RESERVE_OWNED_MEMORY | MEM_RESERVE_LARGE_PAGES,
				     &LoaderHeapVad));
    assert(LoaderHeapVad != NULL);
    RET_ERR(MmCommitVirtualMemoryEx(&Process->VSpace, LoaderHeapVad->AvlNode.Key,
				    NTDLL_LOADER_HEAP_COMMIT));
    Process->InitInfo.LoaderHeapStart = LoaderHeapVad->AvlNode.Key;

    /* Reserve and commit the process heap if target is a PE image */
    if (PeImage) {
	PIO_FILE_CONTROL_BLOCK Fcb = Section->ImageSectionObject->Fcb;
	PIMAGE_NT_HEADERS NtHeader = RtlImageNtHeader(Fcb);
	if (!NtHeader) {
	    /* This shouldn't happen since we have already verified the image above. */
	    assert(FALSE);
	    return STATUS_INVALID_IMAGE_FORMAT;
	}
	MWORD ProcessHeapReserve = PAGE_ALIGN_UP(NtHeader->OptionalHeader.SizeOfHeapReserve);
	MWORD ProcessHeapCommit = PAGE_ALIGN_UP(NtHeader->OptionalHeader.SizeOfHeapCommit);
	if (ProcessHeapReserve == 0) {
	    ProcessHeapReserve = PROCESS_HEAP_DEFAULT_RESERVE;
	}
	if (ProcessHeapCommit == 0) {
	    ProcessHeapCommit = PROCESS_HEAP_DEFAULT_COMMIT;
	}
	if (ProcessHeapReserve < ProcessHeapCommit) {
	    ProcessHeapReserve = ProcessHeapCommit;
	}
	PMMVAD ProcessHeapVad = NULL;
	RET_ERR(MmReserveVirtualMemoryEx(&Process->VSpace, USER_IMAGE_REGION_START,
					 USER_ADDRESS_END, ProcessHeapReserve, 0, 0,
					 MEM_RESERVE_OWNED_MEMORY | MEM_RESERVE_LARGE_PAGES,
					 &ProcessHeapVad));
	assert(ProcessHeapVad != NULL);
	RET_ERR(MmCommitVirtualMemoryEx(&Process->VSpace, ProcessHeapVad->AvlNode.Key,
					ProcessHeapCommit));
	Process->InitInfo.ProcessHeapStart = ProcessHeapVad->AvlNode.Key;
	Process->InitInfo.ProcessHeapReserve = ProcessHeapReserve;
	Process->InitInfo.ProcessHeapCommit = ProcessHeapCommit;
    }

    /* Reserve and commit the process environment block. */
    PMMVAD PebVad = NULL;
    RET_ERR(MmReserveVirtualMemoryEx(&Process->VSpace, USER_IMAGE_REGION_START,
				     USER_ADDRESS_END, PEB_RESERVE, 0, 0,
				     MEM_RESERVE_OWNED_MEMORY | MEM_RESERVE_TOP_DOWN,
				     &PebVad));
    assert(PebVad != NULL);
    RET_ERR(MmCommitVirtualMemoryEx(&Process->VSpace, PebVad->AvlNode.Key,
				    PEB_COMMIT));
    Process->InitInfo.PebAddress = PebVad->AvlNode.Key;

    /* Reserve the client address space dedicated for IPC buffers and TEBs. */
    RET_ERR(MmReserveVirtualMemoryEx(&Process->VSpace, IPC_BUFFER_START,
				     IPC_BUFFER_END, IPC_BUFFER_END - IPC_BUFFER_START,
				     IPC_REGION_LOW_ZERO_BITS, 0,
				     MEM_RESERVE_BITMAP_MANAGED, &Process->IpcRegionVad));

    /* Map the KUSER_SHARED_DATA into the client address space (read-only). */
    PMMVAD ClientSharedDataVad = NULL;
    RET_ERR(MmReserveVirtualMemoryEx(&Process->VSpace, USER_SHARED_DATA,
				     0, sizeof(KUSER_SHARED_DATA), 0, 0,
				     MEM_RESERVE_MIRRORED_MEMORY | MEM_RESERVE_READ_ONLY,
				     &ClientSharedDataVad));
    assert(ClientSharedDataVad != NULL);
    assert(ClientSharedDataVad->AvlNode.Key == USER_SHARED_DATA);
    MmRegisterMirroredVad(ClientSharedDataVad, PspUserSharedDataVad, MmCached);
    RET_ERR(MmCommitVirtualMemoryEx(&Process->VSpace, USER_SHARED_DATA,
				    sizeof(KUSER_SHARED_DATA)));

    if (DriverObject) {
	RET_ERR(PspMapSharedRegion(Process, PspDriverRegionServerVad, NULL,
				   DRIVER_IO_PACKET_BUFFER_COMMIT,
				   DRIVER_IO_PACKET_BUFFER_COMMIT, TRUE,
				   &DriverObject->IncomingIoPacketsServerAddr,
				   &DriverObject->IncomingIoPacketsClientAddr));
	RET_ERR(MmMapMirroredMemory(&MiNtosVaddrSpace,
				    DriverObject->IncomingIoPacketsServerAddr,
				    &MiNtosVaddrSpace,
				    DriverObject->IncomingIoPacketsServerAddr +
				    DRIVER_IO_PACKET_BUFFER_COMMIT,
				    DRIVER_IO_PACKET_BUFFER_COMMIT,
				    MM_RIGHTS_RW, MM_ATTRIBUTES_DEFAULT, FALSE));
	RET_ERR(MmMapMirroredMemory(&MiNtosVaddrSpace,
				    DriverObject->IncomingIoPacketsServerAddr,
				    &Process->VSpace,
				    DriverObject->IncomingIoPacketsClientAddr +
				    DRIVER_IO_PACKET_BUFFER_COMMIT,
				    DRIVER_IO_PACKET_BUFFER_COMMIT,
				    MM_RIGHTS_RO, MM_ATTRIBUTES_DEFAULT, FALSE));
	RET_ERR(PspMapSharedRegion(Process, PspDriverRegionServerVad, NULL,
				   DRIVER_IO_PACKET_BUFFER_COMMIT,
				   DRIVER_IO_PACKET_BUFFER_COMMIT, FALSE,
				   &DriverObject->OutgoingIoPacketsServerAddr,
				   &DriverObject->OutgoingIoPacketsClientAddr));
	RET_ERR(MmMapMirroredMemory(&MiNtosVaddrSpace,
				    DriverObject->OutgoingIoPacketsServerAddr,
				    &MiNtosVaddrSpace,
				    DriverObject->OutgoingIoPacketsServerAddr +
				    DRIVER_IO_PACKET_BUFFER_COMMIT,
				    DRIVER_IO_PACKET_BUFFER_COMMIT,
				    MM_RIGHTS_RW, MM_ATTRIBUTES_DEFAULT, FALSE));
	RET_ERR(MmMapMirroredMemory(&MiNtosVaddrSpace,
				    DriverObject->OutgoingIoPacketsServerAddr,
				    &Process->VSpace,
				    DriverObject->OutgoingIoPacketsClientAddr +
				    DRIVER_IO_PACKET_BUFFER_COMMIT,
				    DRIVER_IO_PACKET_BUFFER_COMMIT,
				    MM_RIGHTS_RW, MM_ATTRIBUTES_DEFAULT, FALSE));
	PNTDLL_DRIVER_INIT_INFO DriverInitInfo = &Process->InitInfo.DriverInitInfo;
	DriverInitInfo->IncomingIoPacketBuffer = DriverObject->IncomingIoPacketsClientAddr;
	DriverInitInfo->OutgoingIoPacketBuffer = DriverObject->OutgoingIoPacketsClientAddr;
	MWORD InitialCoroutineStackTop = 0;
	RET_ERR(PsMapDriverCoroutineStack(Process, &InitialCoroutineStackTop));
	Process->InitInfo.DriverInitInfo.InitialCoroutineStackTop = InitialCoroutineStackTop;
    }

    /* Create the Event objects used by the NTDLL ldr component. Note if creation of
     * these events failed, we need to cleanup the handle entries here because in the
     * delete routine of the PROCESS object, we require that the handle table of the
     * process be empty (PsTerminateProcess is required to cleanup the handle table). */
#define DECLARE_EVENT_HANDLE(ObjName)				\
    PHANDLE_TABLE_ENTRY ObjName ## HandleTableEntry = NULL
    DECLARE_EVENT_HANDLE(CriticalSectionLockSemaphore);
    DECLARE_EVENT_HANDLE(LoaderLockSemaphore);
    DECLARE_EVENT_HANDLE(FastPebLockSemaphore);
    DECLARE_EVENT_HANDLE(ProcessHeapListLockSemaphore);
    DECLARE_EVENT_HANDLE(VectoredHandlerLockSemaphore);
    DECLARE_EVENT_HANDLE(ProcessHeapLockSemaphore);
    DECLARE_EVENT_HANDLE(LoaderHeapLockSemaphore);
#undef DECLARE_EVENT_HANDLE
    NTSTATUS Status;
#define CREATE_EVENT(ObjName)						\
    IF_ERR_GOTO(fail, Status, ExCreateEvent(Process,			\
					    SynchronizationEvent,	\
					    EVENT_ALL_ACCESS, 0,	\
					    &Process->ObjName,		\
					    &Process->InitInfo.ObjName,	\
					    &ObjName##HandleTableEntry))
    CREATE_EVENT(CriticalSectionLockSemaphore);
    CREATE_EVENT(LoaderLockSemaphore);
    CREATE_EVENT(FastPebLockSemaphore);
    CREATE_EVENT(ProcessHeapListLockSemaphore);
    CREATE_EVENT(VectoredHandlerLockSemaphore);
    CREATE_EVENT(ProcessHeapLockSemaphore);
    CREATE_EVENT(LoaderHeapLockSemaphore);
#undef CREATE_EVENT

    /* Generate a per-process security cookie */
    LARGE_INTEGER SystemTime = { .QuadPart = KeQuerySystemTime().SystemTime };
    Process->Cookie =
	KeQueryInterruptTime().InterruptTime ^ SystemTime.LowPart ^ SystemTime.HighPart;

    /* Every process owns an independent primary token. If no parent token
     * was supplied (for internal system processes), clone the bootstrap
     * System token. */
    IF_ERR_GOTO(fail, Status,
		SeCreatePrimaryToken(Ctx->PrimaryToken, &Process->PrimaryToken));

    InsertTailList(&PspProcessList, &Process->ProcessListEntry);

    return STATUS_SUCCESS;

fail:
#define CLEANUP_HANDLE_ENTRY(ObjName)			\
    if (ObjName##HandleTableEntry) {			\
	ObRemoveHandle(ObjName##HandleTableEntry);	\
    }
    CLEANUP_HANDLE_ENTRY(CriticalSectionLockSemaphore);
    CLEANUP_HANDLE_ENTRY(LoaderLockSemaphore);
    CLEANUP_HANDLE_ENTRY(FastPebLockSemaphore);
    CLEANUP_HANDLE_ENTRY(ProcessHeapListLockSemaphore);
    CLEANUP_HANDLE_ENTRY(VectoredHandlerLockSemaphore);
    CLEANUP_HANDLE_ENTRY(ProcessHeapLockSemaphore);
    CLEANUP_HANDLE_ENTRY(LoaderHeapLockSemaphore);
#undef CLEANUP_HANDLE_ENTRY
    return Status;
}

/*
 * Create a THREAD object for the given PROCESS object.
 *
 * If you did not specify PS_CREATE_THREAD_SUSPENDED, the thread is scheduled
 * immediately after this routine returns. In this case you need to call
 * PsTerminateThread to terminate the thread safely. Simply dereferencing the
 * THREAD object is incorrect in this case.
 */
NTSTATUS PsCreateThread(IN PPROCESS Process,
                        IN PCONTEXT ThreadContext,
                        IN PINITIAL_TEB InitialTeb,
			IN OPTIONAL PIO_DRIVER_OBJECT DriverObject,
                        IN ULONG Flags,
			OUT PTHREAD *pThread)
{
    assert(Process != NULL);

    if (Process->ImageSection == NULL) {
	return STATUS_NTOS_BUG;
    }

    if (!Process->ImageSection->Flags.Image) {
	return STATUS_NTOS_BUG;
    }

    if (Process->ImageSection->ImageSectionObject == NULL) {
	return STATUS_NTOS_BUG;
    }

    PTHREAD Thread = NULL;
    THREAD_CREATION_CONTEXT CreaCtx = {
	.Process = Process,
	.Context = ThreadContext,
	.InitialTeb = InitialTeb,
	.DriverObject = DriverObject,
	.CreateSuspended = !!(Flags & PS_CREATE_THREAD_SUSPENDED),
	.IsrThread = !!(Flags & PS_CREATE_ISR_THREAD),
	.DpcThread = !!(Flags & PS_CREATE_DPC_THREAD),
    };
    RET_ERR(ObCreateObject(OBJECT_TYPE_THREAD, (POBJECT *)&Thread, &CreaCtx));
    *pThread = Thread;
    return STATUS_SUCCESS;
}

static NTSTATUS PspCreateProcess(IN OPTIONAL PSECTION ImageSection,
				 IN OPTIONAL PIO_DRIVER_OBJECT DriverObject,
				 IN OPTIONAL PTOKEN PrimaryToken,
				 OUT PPROCESS *pProcess)
{
    assert(pProcess != NULL);

    PPROCESS Process = NULL;
    PROCESS_CREATION_CONTEXT CreaCtx = {
	.DriverObject = DriverObject,
	.ImageSection = ImageSection,
	.PrimaryToken = PrimaryToken,
    };
    RET_ERR(ObCreateObject(OBJECT_TYPE_PROCESS, (POBJECT *)&Process, &CreaCtx));
    *pProcess = Process;
    return STATUS_SUCCESS;
}

NTSTATUS PsCreateProcess(IN OPTIONAL PSECTION ImageSection,
			 IN OPTIONAL PIO_DRIVER_OBJECT DriverObject,
			 OUT PPROCESS *pProcess)
{
    return PspCreateProcess(ImageSection, DriverObject, NULL, pProcess);
}

NTSTATUS NtCreateThread(IN ASYNC_STATE State,
                        OUT HANDLE *ThreadHandle,
                        IN ACCESS_MASK DesiredAccess,
                        IN OPTIONAL OB_OBJECT_ATTRIBUTES ObjectAttributes,
                        IN HANDLE ProcessHandle,
                        OUT CLIENT_ID *ClientId,
                        IN PCONTEXT ThreadContext,
                        IN PINITIAL_TEB InitialTeb,
                        IN BOOLEAN CreateSuspended)
{
    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    assert(Thread->Process != NULL);

    PPROCESS Process = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, ProcessHandle,
				      PROCESS_CREATE_THREAD,
				      OBJECT_TYPE_PROCESS, (POBJECT *)&Process,
				      NULL));
    assert(Process != NULL);
    ObDereferenceObject(Process);

    PTHREAD CreatedThread = NULL;
    /* The newly created thread will increase the reference count of the process
     * object and decrease it when the thread exits or is terminated. */
    RET_ERR(PsCreateThread(Process, ThreadContext, InitialTeb, NULL,
			   CreateSuspended ? PS_CREATE_THREAD_SUSPENDED : 0,
			   &CreatedThread));
    /* The newly created thread object will have refcount 2. Although NT API semantics
     * states that thread object is always created as a temporary object, we don't make
     * it temporary at this point. The refcount decrement is done in PsTerminateThread,
     * when the thread exits. */
    RET_ERR_EX(ObCreateHandle(Thread->Process, CreatedThread, DesiredAccess,
			      ObjectAttributes.Attributes & (OBJ_INHERIT | OBJ_KERNEL_HANDLE),
			      FALSE, ThreadHandle, NULL),
	       PsTerminateThread(CreatedThread, Status, State.AsyncContext));
    *ClientId = PsGetClientId(CreatedThread);
    return STATUS_SUCCESS;
}

NTSTATUS NtCreateProcess(IN ASYNC_STATE State,
                         OUT HANDLE *ProcessHandle,
                         IN ACCESS_MASK DesiredAccess,
                         IN OPTIONAL OB_OBJECT_ATTRIBUTES ObjectAttributes,
                         IN HANDLE ParentProcess,
                         IN BOOLEAN InheritObjectTable,
                         IN HANDLE SectionHandle,
                         IN HANDLE DebugPort,
                         IN HANDLE ExceptionPort)
{
    return NtCreateProcessEx(State, ProcessHandle, DesiredAccess, ObjectAttributes,
			     ParentProcess, InheritObjectTable, SectionHandle,
			     DebugPort, ExceptionPort, FALSE);
}

NTSTATUS NtCreateProcessEx(IN ASYNC_STATE State,
			   OUT HANDLE *ProcessHandle,
			   IN ACCESS_MASK DesiredAccess,
			   IN OPTIONAL OB_OBJECT_ATTRIBUTES ObjectAttributes,
			   IN HANDLE ParentProcess,
			   IN ULONG Flags,
			   IN HANDLE SectionHandle,
			   IN HANDLE DebugPort,
			   IN HANDLE ExceptionPort,
			   IN BOOLEAN InJob)
{
    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    assert(Thread->Process != NULL);
    NTSTATUS Status = STATUS_SUCCESS;

    /* Inheriting address space from parent process is not yet implemented */
    if (SectionHandle == NULL) {
	UNIMPLEMENTED;
    }

    PSECTION Section = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, SectionHandle,
				      SECTION_MAP_EXECUTE,
				      OBJECT_TYPE_SECTION, (POBJECT *)&Section,
				      NULL));
    assert(Section != NULL);
    ObDereferenceObject(Section);
    if (!Section->Flags.Image) {
	return STATUS_INVALID_PARAMETER_6;
    }

    PPROCESS Parent = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, ParentProcess,
				      PROCESS_CREATE_PROCESS,
				      OBJECT_TYPE_PROCESS, (POBJECT *)&Parent,
				      NULL));
    if (Parent->PrimaryToken == NULL) {
	ObDereferenceObject(Parent);
	return STATUS_NO_TOKEN;
    }

    PLPC_PORT_OBJECT DebugPortObject = NULL;
    PLPC_PORT_OBJECT ExceptionPortObject = NULL;
    PPROCESS Process = NULL;
    if (DebugPort) {
	Status = ObReferenceObjectByHandle(Thread, DebugPort, PORT_CONNECT,
					   OBJECT_TYPE_LPC_PORT,
					   (POBJECT *)&DebugPortObject, NULL);
	if (!NT_SUCCESS(Status)) {
	    goto Fail;
	}
    }
    if (ExceptionPort) {
	Status = ObReferenceObjectByHandle(Thread, ExceptionPort, PORT_CONNECT,
					   OBJECT_TYPE_LPC_PORT,
					   (POBJECT *)&ExceptionPortObject, NULL);
	if (!NT_SUCCESS(Status)) {
	    goto Fail;
	}
    }

    /* The newly created process will increase the reference count of the image section
     * object and decrease it when the process exits or is terminated. */
    Status = PspCreateProcess(Section, NULL, Parent->PrimaryToken, &Process);
    ObDereferenceObject(Parent);
    Parent = NULL;
    if (!NT_SUCCESS(Status)) {
	goto Fail;
    }
    /* Like the case of thread objects, the newly created thread object will have
     * refcount 2, but we don't make decrement its refcount at this point. That is
     * done in PsTerminateProcess, when the process exits. */
    Status = ObCreateHandle(Thread->Process, Process, DesiredAccess,
			    ObjectAttributes.Attributes & (OBJ_INHERIT | OBJ_KERNEL_HANDLE),
			    FALSE, ProcessHandle, NULL);
    if (!NT_SUCCESS(Status)) {
	goto Fail;
    }

    /* The NT kernel sets the ArbitraryUserPointer member of the calling thread's TIB
     * to the newly created thread's PEB address so the usermode loader (which runs
     * inside the calling thread) knows where the PEB of the new process is. */
    ((PNT_TIB)(Thread->IpcBufferServerAddr + NT_TIB_OFFSET))->ArbitraryUserPointer =
	(PVOID)Process->InitInfo.PebAddress;
    Process->DebugPort = DebugPortObject;
    Process->ExceptionPort = ExceptionPortObject;

    return STATUS_SUCCESS;

Fail:
    if (DebugPortObject) {
	ObDereferenceObject(DebugPortObject);
    }
    if (ExceptionPortObject) {
	ObDereferenceObject(ExceptionPortObject);
    }
    if (Process) {
	ObDereferenceObject(Process);
    }
    if (Parent) {
	ObDereferenceObject(Parent);
    }
    return Status;
}

NTSTATUS NtOpenProcess(IN ASYNC_STATE AsyncState,
		       OUT HANDLE *ProcessHandle,
		       IN ACCESS_MASK DesiredAccess,
		       IN OB_OBJECT_ATTRIBUTES ObjectAttributes,
		       IN OPTIONAL PCLIENT_ID ClientId)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    assert(Thread->Process != NULL);
    *ProcessHandle = NULL;

    if (ObjectAttributes.ObjectNameBuffer != NULL) {
	if (ClientId != NULL) {
	    return STATUS_INVALID_PARAMETER_MIX;
	}
	return ObOpenObjectByName(AsyncState, ObjectAttributes,
				  OBJECT_TYPE_PROCESS, DesiredAccess,
				  NULL, ProcessHandle);
    }

    if (ClientId == NULL) {
	return STATUS_INVALID_PARAMETER_MIX;
    }

    if (ClientId->UniqueProcess == NULL) {
	return STATUS_INVALID_PARAMETER;
    }

    PPROCESS Process = NULL;
    LoopOverList(Candidate, &PspProcessList, PROCESS, ProcessListEntry) {
	if ((HANDLE)PsGetProcessId(Candidate) == ClientId->UniqueProcess) {
	    if (Candidate->Terminated) {
		return STATUS_PROCESS_IS_TERMINATING;
	    }
	    Process = Candidate;
	    break;
	}
    }
    if (Process == NULL) {
	return STATUS_INVALID_CID;
    }

    return ObCreateHandle(Thread->Process, Process, DesiredAccess,
			  ObjectAttributes.Attributes & (OBJ_INHERIT | OBJ_KERNEL_HANDLE),
			  FALSE, ProcessHandle, NULL);
}

NTSTATUS NtOpenThread(IN ASYNC_STATE AsyncState,
		      OUT HANDLE *ThreadHandle,
		      IN ACCESS_MASK DesiredAccess,
		      IN OB_OBJECT_ATTRIBUTES ObjectAttributes,
		      IN OPTIONAL PCLIENT_ID ClientId)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    assert(Thread->Process != NULL);
    *ThreadHandle = NULL;

    if (ObjectAttributes.ObjectNameBuffer != NULL) {
	if (ClientId != NULL) {
	    return STATUS_INVALID_PARAMETER_MIX;
	}
	return ObOpenObjectByName(AsyncState, ObjectAttributes,
				  OBJECT_TYPE_THREAD, DesiredAccess,
				  NULL, ThreadHandle);
    }

    if (ClientId == NULL) {
	return STATUS_INVALID_PARAMETER_MIX;
    }

    if (ClientId->UniqueThread == NULL) {
	return STATUS_INVALID_PARAMETER;
    }

    PTHREAD TargetThread = NULL;
    PPROCESS TargetProcess = NULL;
    LoopOverList(CandidateProcess, &PspProcessList, PROCESS, ProcessListEntry) {
	if (ClientId->UniqueProcess != NULL &&
	    (HANDLE)PsGetProcessId(CandidateProcess) != ClientId->UniqueProcess) {
	    continue;
	}
	LoopOverList(CandidateThread, &CandidateProcess->ThreadList, THREAD,
		     ThreadListEntry) {
	    if ((HANDLE)PsGetThreadId(CandidateThread) == ClientId->UniqueThread) {
		TargetThread = CandidateThread;
		TargetProcess = CandidateProcess;
		break;
	    }
	}
	if (TargetThread != NULL) {
	    break;
	}
    }
    if (TargetThread == NULL) {
	return STATUS_INVALID_CID;
    }
    if (TargetProcess->Terminated) {
	return STATUS_PROCESS_IS_TERMINATING;
    }
    if (TargetThread->Terminated) {
	return STATUS_THREAD_IS_TERMINATING;
    }

    return ObCreateHandle(Thread->Process, TargetThread, DesiredAccess,
			  ObjectAttributes.Attributes & (OBJ_INHERIT | OBJ_KERNEL_HANDLE),
			  FALSE, ThreadHandle, NULL);
}

NTSTATUS NtGetContextThread(IN ASYNC_STATE State,
			    IN HANDLE ThreadHandle,
			    OUT PCONTEXT Context)
{
    UNIMPLEMENTED;
}

NTSTATUS NtSetContextThread(IN ASYNC_STATE State,
			    IN HANDLE ThreadHandle,
			    IN PCONTEXT Context)
{
    UNIMPLEMENTED;
}
