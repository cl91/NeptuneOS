#include "psp.h"

/*
 * Unmaps the client-server shared region.
 *
 * See PspMapSharedRegion in create.c
 */
static VOID PspUnmapSharedRegion(IN MWORD ServerStart,
				 IN PPROCESS ClientProcess,
				 IN MWORD ClientStart)
{
    assert(ClientProcess != NULL);
    if (ServerStart != 0) {
	assert(ClientStart != 0);
	MmUnmapServerRegion(ServerStart);
	MmUnmapRegion(&ClientProcess->VSpace, ClientStart);
    }
}

/*
 * Note that since this is called when THREAD object creation fails, it
 * must be able to clean up partially created objects.
 *
 * Refer to the create routine for the order in which the sub-objects of
 * the THREAD object is created.
 */
VOID PspThreadObjectDeleteProc(IN POBJECT Object)
{
    DbgTrace("Deleting thread %p\n", Object);
    assert(Object != NULL);
    PTHREAD Thread = (PTHREAD)Object;
    /* If we didn't even get to create the TCB cap, simply return */
    if (Thread->Process == NULL) {
	return;
    }
    if (Thread->ImpersonationToken != NULL) {
	ObDereferenceObject(Thread->ImpersonationToken);
	Thread->ImpersonationToken = NULL;
    }

#ifndef _WIN64
    /* If we have generated the thread ID, remove it */
    if (Thread->CidMapNode.Key) {
	AvlTreeRemoveNode(&PspCidMap, &Thread->CidMapNode);
    }
#endif

    /* Remove the thread from its PROCESS object's thread list */
    assert(Thread->ThreadListEntry.Flink != NULL);
    assert(Thread->ThreadListEntry.Blink != NULL);
    assert(!IsListEmpty(&Thread->ThreadListEntry));
    RemoveEntryList(&Thread->ThreadListEntry);

    /* Deallocate the async context objects of the thread */
    KeDeallocateThreadAsyncContexts(Thread);

    /* Destroy the async notification if the thread has created one. */
    if (Thread->AsyncNotification.TreeNode.Cap) {
	KeDestroyNotification(&Thread->AsyncNotification);
    }

    /* Clean up the APC objects queued to this thread */
    LoopOverList(Apc, &Thread->QueuedApcList, KAPC, ThreadApcListEntry) {
	UNUSED BOOLEAN Inserted = KeRemoveQueuedApc(Apc);
	assert(Inserted);
    }

    /* Remove all timers set by this thread (through NtSetTimer) */
    LoopOverList(Timer, &Thread->TimerApcList, TIMER, ThreadLink) {
	assert(Timer->ApcThread == Thread);
	Timer->ApcThread = NULL;
	RemoveEntryList(&Timer->ThreadLink);
    }

    /* By this point all LPC port connections established by the thread should have
     * been closed. Nonetheless we will close them here if they have not been closed. */
    assert(IsListEmpty(&Thread->LpcConnectionList));
    LoopOverList(Connection, &Thread->LpcConnectionList, LPC_PORT_CONNECTION, ThreadLink) {
	ExClosePortConnection(Connection, STATUS_THREAD_IS_TERMINATING);
    }

    /* Free the debug name allocated during thread creation */
    if (Thread->DebugName != NULL) {
	PspFreePool(Thread->DebugName);
    }

    /* Since the drivers use the TEB page of the event loop thread to store the
     * IO packet buffer pointers, we need to unlink the driver from the pending
     * driver list and its signal group, so the Executive service loop will no
     * longer try to access them. */
    PIO_DRIVER_OBJECT DriverObject = IoGetDriverObjectFromProcess(Thread->Process);
    if (DriverObject && Thread->InitialThread) {
	IoUnlinkDriverFromServiceLoop(DriverObject);
    }

    /* Release the IPC buffers and the TEB of the thread. Note that both the
     * client side frames and the server side frames are unmapped and then freed. */
    PspUnmapSharedRegion(Thread->IpcBufferServerAddr, Thread->Process,
			 Thread->IpcBufferClientAddr);

    /* Clean up the service endpoints of the THREAD object */
    KeDisableThreadServices(Thread);

    /* If we are in the ready list, remove us from it. */
    KeRemoveThreadFromReadyList(Thread);

    /* Delete any inner CNodes installed in the thread's outer CNode. */
    if (Thread->PrivateCNodes != NULL) {
	ULONG OuterCNodeSize = 1UL << THREAD_OUTER_CNODE_LOG2SIZE;
	for (ULONG i = 1; i < OuterCNodeSize; i++) {
	    if (Thread->PrivateCNodes[i] != NULL) {
		MmDeleteCNode(Thread->PrivateCNodes[i]);
	    }
	}
	PspFreePool(Thread->PrivateCNodes);
	Thread->PrivateCNodes = NULL;
    }

    /* Delete the thread-private CNode. This will revoke all caps within it. */
    MmDeleteCNode(Thread->CSpace);

    /* Dereference the PROCESS object because we increased it during THREAD
     * object creation */
    ObDereferenceObject(Thread->Process);

    /* Finally, delete the TCB object */
    MmCapTreeDeleteNode(&Thread->TreeNode);
}

VOID PspProcessObjectDeleteProc(IN POBJECT Object)
{
    DbgTrace("Deleting process %p\n", Object);
    PPROCESS Process = Object;
    if (Process->PrimaryToken != NULL) {
	ObDereferenceObject(Process->PrimaryToken);
	Process->PrimaryToken = NULL;
    }
    if (Process->ExceptionPort != NULL) {
	ObDereferenceObject(Process->ExceptionPort);
	Process->ExceptionPort = NULL;
    }
    if (Process->DebugPort != NULL) {
	ObDereferenceObject(Process->DebugPort);
	Process->DebugPort = NULL;
    }
    if (!Process->ImageSection) {
	return;
    }
    /* At this point the handle table should be empty. */
    assert(!Process->HandleTable.Tree.BalancedRoot);
    /* The thread list should be empty as well. */
    assert(IsListEmpty(&Process->ThreadList));
    KeDetachDispatcherObject(&Process->Header);
    ObDereferenceObject(Process->ImageSection);
    /* Close all LPC port objects created by the process */
    LoopOverList(Port, &Process->PortObjectList, LPC_PORT_OBJECT, ServerProcessLink) {
	ExClosePort(Port);
    }
#define DESTROY_EVENT(ObjName)					\
    if (Process->ObjName) {					\
	assert(ObGetObjectRefCount(Process->ObjName) == 1);	\
	ObDereferenceObject(Process->ObjName);			\
    }
    DESTROY_EVENT(CriticalSectionLockSemaphore);
    DESTROY_EVENT(LoaderLockSemaphore);
    DESTROY_EVENT(FastPebLockSemaphore);
    DESTROY_EVENT(ProcessHeapListLockSemaphore);
    DESTROY_EVENT(VectoredHandlerLockSemaphore);
    DESTROY_EVENT(ProcessHeapLockSemaphore);
    DESTROY_EVENT(LoaderHeapLockSemaphore);
#undef DESTROY_EVENT
    MmDestroyVSpace(&Process->VSpace);
    MmDeleteCNode(Process->SharedCNode);
    RemoveEntryList(&Process->ProcessListEntry);
#ifndef _WIN64
    /* If we have generated the process ID, remove it */
    if (Process->CidMapNode.Key) {
	AvlTreeRemoveNode(&PspCidMap, &Process->CidMapNode);
    }
#endif
}

static NTSTATUS PspSuspendThread(IN MWORD Cap)
{
    int Error = seL4_TCB_Suspend(Cap);

    if (Error != 0) {
	DbgTrace("seL4_TCB_Suspend failed for thread cap 0x%zx with error %d\n",
		 Cap, Error);
	return SEL4_ERROR(Error);
    }

    return STATUS_SUCCESS;
}

/*
 * This routine dereferences the thread object created by PsCreateThread.
 */
NTSTATUS PsTerminateThread(IN PTHREAD Thread,
			   IN NTSTATUS ExitStatus,
			   IN OPTIONAL PASYNC_CONTEXT ActiveAsyncCtx)
{
    assert(Thread->Process != NULL);
    if (Thread->Terminated) {
	DbgTrace("Thread %s already terminated (exit status 0x%08x)\n",
		 Thread->DebugName, Thread->ExitStatus);
	return STATUS_THREAD_IS_TERMINATING;
    }
    DbgTrace("Terminating thread %s with status 0x%08x\n",
	     Thread->DebugName, ExitStatus);
    Thread->ExitStatus = ExitStatus;
    Thread->Terminated = TRUE;
    /* If the thread to terminate is the main event loop of a driver thread,
     * set the InitializationDone event to wake up the thread waiting on NtLoadDriver */
    PIO_DRIVER_OBJECT DriverObject = IoGetDriverObjectFromProcess(Thread->Process);
    if (DriverObject && Thread->InitialThread) {
	KeSetEvent(&DriverObject->InitializationDoneEvent);
    }
    /* Suspend the thread. This is needed so the thread doesn't keep running
     * when there are other objects referring to the thread (in which case
     * the dereference below does not yet delete the THREAD object). */
    RET_ERR(PspSuspendThread(Thread->TreeNode.Cap));
    KeRemoveThreadFromReadyList(Thread);
    /* Cancel all async context of the thread, except the currently active one.
     * An active async context is distinguished by the fact that its thread
     * pointer is not NULL. */
    KeCancelThreadInactiveAsyncContexts(Thread, ActiveAsyncCtx);
    /* Destroy the async notification now that the thread is suspended and
     * will not be resumed. We need to do this here because for drivers this
     * is derived from the notifications in the driver object, and we require
     * that all derived caps be deleted before the parent cap is deleted. In
     * PsTerminateProcess we will hold a reference to the driver object so
     * that thread termination happens before the driver object deletion
     * routine is called. */
    if (Thread->AsyncNotification.TreeNode.Cap) {
	KeDestroyNotification(&Thread->AsyncNotification);
    }
    /* Close all LPC port connections established by the thread. Since LPC
     * connections increase the refcount of the client thread object, we need
     * to close them here rather than in the thread delete routine. */
    LoopOverList(Connection, &Thread->LpcConnectionList, LPC_PORT_CONNECTION, ThreadLink) {
	ExClosePortConnection(Connection, STATUS_THREAD_IS_TERMINATING);
    }
    /* Dereference the THREAD object so the object manager will delete it
     * (if no one else is referring to it) */
    ObDereferenceObject(Thread);
    return STATUS_SUCCESS;
}

/* A system thread should never be terminated. To aid debugging in debug build we
 * generate an assertion. On release build we simply suspend the thread.
 */
NTSTATUS PsTerminateSystemThread(IN PSYSTEM_THREAD Thread)
{
    assert(FALSE);
    return PspSuspendThread(Thread->TreeNode.Cap);
}

/*
 * Thread termination port registration
 */
NTSTATUS NtRegisterThreadTerminatePort(IN ASYNC_STATE AsyncState,
				       IN LOCAL_HANDLE PortHandle)
{
    UNIMPLEMENTED;
}

NTSTATUS NtTerminateThread(IN ASYNC_STATE State,
                           IN HANDLE ThreadHandle,
                           IN NTSTATUS ExitStatus)
{
    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    PTHREAD ThreadToTerminate = NULL;
    if (ThreadHandle == NULL) {
	ThreadHandle = NtCurrentThread();
    }
    RET_ERR(ObReferenceObjectByHandle(Thread, ThreadHandle, THREAD_TERMINATE,
				      OBJECT_TYPE_THREAD, (POBJECT *)&ThreadToTerminate,
				      NULL));
    BOOLEAN TerminatingSelf = ThreadToTerminate == Thread;
    ObDereferenceObject(ThreadToTerminate);
    assert(ThreadToTerminate != NULL);
    PsTerminateThread(ThreadToTerminate, ExitStatus, State.AsyncContext);
    /* If the current thread is terminating, do not reply to it */
    return TerminatingSelf ? STATUS_NTOS_NO_REPLY : STATUS_SUCCESS;
}

static VOID PspTerminateProcessThreads(IN PPROCESS Process,
				       IN OPTIONAL PTHREAD ExcludedThread,
				       IN NTSTATUS ExitStatus,
				       IN OPTIONAL PASYNC_CONTEXT ActiveAsyncCtx)
{
    LoopOverList(ThreadToTerminate, &Process->ThreadList, THREAD, ThreadListEntry) {
	if (ThreadToTerminate != ExcludedThread) {
	    PsTerminateThread(ThreadToTerminate, ExitStatus, ActiveAsyncCtx);
	}
    }
}

/*
 * This routine dereferences the process object created by PsCreateProcess.
 */
NTSTATUS PsTerminateProcess(IN ASYNC_STATE State,
			    IN PPROCESS Process,
			    IN NTSTATUS ExitStatus)
{
    NTSTATUS Status;
    ASYNC_BEGIN(State, Thread, Locals, {
	    HANDLE HandleToClose;
	    PIO_DRIVER_OBJECT DriverObject;
	});
    if (Process->Terminated) {
	DbgTrace("Process %p (%s) already terminated (exit status 0x%08x)\n",
		 Process, KEDBG_PROCESS_TO_FILENAME(Process), ExitStatus);
	ASYNC_RETURN(State, STATUS_PROCESS_IS_TERMINATING);
    }
    DbgTrace("Terminating process %p (%s) with status 0x%08x\n",
	     Process, KEDBG_PROCESS_TO_FILENAME(Process), ExitStatus);
    Process->ExitStatus = ExitStatus;
    Process->Terminated = TRUE;

    /* Make sure the calling thread is not deleted prematurely. */
    ObReferenceObjectByPointer(Thread);

    /* If we are terminating a running driver process, unload the driver.
     * This will eventually detach the driver object from the process, once
     * the refcount of the driver object goes to zero. */
    Locals->DriverObject = IoGetDriverObjectFromProcess(Process);
    if (!Locals->DriverObject) {
	goto close;
    }
    /* Keep the driver object alive until the process threads have been
     * terminated and their derived notifications destroyed. */
    ObReferenceObjectByPointer(Locals->DriverObject);
    AWAIT(Status, IoUnloadDriver, State, Locals->DriverObject, ExitStatus);
    if (Status == STATUS_ASYNC_CANCELED) {
	goto out;
    }

close:
    {
	PAVL_NODE Node = AvlGetFirstNode(&Process->HandleTable.Tree);
	if (!Node) {
	    goto out;
	}
	Locals->HandleToClose = (HANDLE)(ULONG_PTR)Node->Key;
    }
    AWAIT(Status, ObCloseHandle, State, Process, Locals->HandleToClose, TRUE);
    if (Status == STATUS_ASYNC_CANCELED) {
	goto out;
    } else {
	goto close;
    }

out:
    PspTerminateProcessThreads(Process, NULL, ExitStatus, State.AsyncContext);
    if (Locals->DriverObject) {
	ObDereferenceObject(Locals->DriverObject);
	Locals->DriverObject = NULL;
    }
    KeSignalDispatcherObject(&Process->Header);
    ObDereferenceObject(Process);
    ObDereferenceObject(Thread);
    ASYNC_END(State, Status == STATUS_ASYNC_CANCELED ? Status : STATUS_SUCCESS);
}

NTSTATUS NtTerminateProcess(IN ASYNC_STATE State,
                            IN HANDLE ProcessHandle,
                            IN NTSTATUS ExitStatus)
{
    NTSTATUS Status;
    ASYNC_BEGIN(State, Thread, Locals, {
	    PPROCESS Process;
	});
    if (ProcessHandle == NULL) {
	Locals->Process = Thread->Process;
	ObReferenceObjectByPointer(Locals->Process);
	if (Locals->Process->Terminated) {
	    Status = STATUS_PROCESS_IS_TERMINATING;
	} else {
	    PspTerminateProcessThreads(Locals->Process, Thread, ExitStatus,
				       State.AsyncContext);
	    Status = STATUS_SUCCESS;
	}
	ObDereferenceObject(Locals->Process);
	ASYNC_RETURN(State, Status);
    }
    ASYNC_RET_ERR(State, ObReferenceObjectByHandle(Thread, ProcessHandle,
						   PROCESS_TERMINATE,
						   OBJECT_TYPE_PROCESS,
						   (POBJECT *)&Locals->Process,
						   NULL));
    /* Before we terminate the give process we need to increase the refcount of the
     * calling thread to make sure it is not deleted prematurely. Otherwise the whole
     * async routine mechanism breaks down (we use the THREAD object to store the async
     * stack, and if the THREAD object is deleted, the async stack becomes invalid). */
    ObReferenceObjectByPointer(Thread);
    AWAIT(Status, PsTerminateProcess, State, Locals->Process, ExitStatus);
    ObDereferenceObject(Locals->Process);
    ObDereferenceObject(Thread);
    if (Status != STATUS_ASYNC_CANCELED) {
	/* If the current process is terminating, do not reply to the calling thread. */
	Status = ProcessHandle == NtCurrentProcess() ? STATUS_NTOS_NO_REPLY : STATUS_SUCCESS;
    }
    ASYNC_END(State, Status);
}

NTSTATUS NtResumeThread(IN ASYNC_STATE AsyncState,
                        IN HANDLE ThreadHandle,
                        OUT OPTIONAL ULONG *SuspendCount)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    PTHREAD ThreadToResume = NULL;
    if (ThreadHandle == NtCurrentThread()) {
	return STATUS_INVALID_PARAMETER_1;
    } else {
	RET_ERR(ObReferenceObjectByHandle(Thread, ThreadHandle, THREAD_SUSPEND_RESUME,
					  OBJECT_TYPE_THREAD, (POBJECT *)&ThreadToResume,
					  NULL));
	ObDereferenceObject(ThreadToResume);
    }
    assert(ThreadToResume != NULL);
    RET_ERR(PsResumeThread(ThreadToResume));
    return STATUS_SUCCESS;
}

NTSTATUS NtSuspendThread(IN ASYNC_STATE State,
			 IN HANDLE ThreadHandle,
			 OUT OPTIONAL PULONG PreviousSuspendCount)
{
    UNIMPLEMENTED;
}
