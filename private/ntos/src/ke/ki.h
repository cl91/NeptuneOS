#pragma once

#include <nt.h>
#include <ntos.h>
#include <sel4/sel4.h>

#define KiAllocatePoolEx(Var, Type, OnError)				\
    ExAllocatePoolEx(Var, Type, sizeof(Type), NTOS_KE_TAG, OnError)
#define KiAllocatePool(Var, Type)	KiAllocatePoolEx(Var, Type, {})
#define KiAllocateArray(Var, Type, Size, OnError)			\
    ExAllocatePoolEx(Var, Type, sizeof(Type) * (Size), NTOS_KE_TAG, OnError)
#define KiFreePool(Var) ExFreePoolWithTag(Var, NTOS_KE_TAG)

typedef ULONG (*KI_DBG_PRINTER)(PCSTR Fmt, ...);

/* Helper function for dumping fault name */
static inline PCSTR KiDbgGetFaultName(IN seL4_Fault_t Fault)
{
    switch (seL4_Fault_get_seL4_FaultType(Fault)) {
    case seL4_Fault_NullFault:
	return "NULL-FAULT";
    case seL4_Fault_CapFault:
	return "CAP-FAULT";
    case seL4_Fault_UnknownSyscall:
	return "UNKNOWN-SYSCALL";
    case seL4_Fault_UserException:
	return "USER-EXCEPTION";
    case seL4_Fault_VMFault:
	return "VM-FAULT";
    }
    return "UNKNOWN-FAULT";
}

#ifdef _M_IX86
static inline MWORD seL4_Fault_UserException_get_FLAGS(IN seL4_Fault_t Fault)
{
    return seL4_Fault_UserException_get_EFLAGS(Fault);
}
#elif defined(_M_ARM64)
static inline MWORD seL4_Fault_UserException_get_FLAGS(IN seL4_Fault_t Fault)
{
    return seL4_Fault_UserException_get_SPSR(Fault);
}
#endif

/* Helper function for dumping thread fault */
static inline VOID KiDbgDumpFault(IN seL4_Fault_t Fault,
				  IN KI_DBG_PRINTER DbgPrinter)
{
    switch (seL4_Fault_get_seL4_FaultType(Fault)) {
    case seL4_Fault_NullFault:
	DbgPrinter("NULL-FAULT\n");
	break;
    case seL4_Fault_CapFault:
	DbgPrinter("CAP-FAULT\n");
	break;
    case seL4_Fault_UnknownSyscall:
	DbgPrinter("UNKNOWN-SYSCALL\n");
	break;
    case seL4_Fault_UserException:
	DbgPrinter("NUMBER 0x%zx CODE 0x%zx FLAGS 0x%zx "
		   "IP %p STACK %p\n",
		   (PVOID)seL4_Fault_UserException_get_Number(Fault),
		   (PVOID)seL4_Fault_UserException_get_Code(Fault),
		   (PVOID)seL4_Fault_UserException_get_FLAGS(Fault),
		   (PVOID)seL4_Fault_UserException_get_FaultIP(Fault),
		   (PVOID)seL4_Fault_UserException_get_Stack(Fault));
	break;
    case seL4_Fault_VMFault:
	DbgPrinter("IP\t %p\tADDR\t%p\n"
		   "PREFETCH %p\tFSR\t%p\n",
		   (PVOID)seL4_Fault_VMFault_get_IP(Fault),
		   (PVOID)seL4_Fault_VMFault_get_Addr(Fault),
		   (PVOID)seL4_Fault_VMFault_get_PrefetchFault(Fault),
		   (PVOID)seL4_Fault_VMFault_get_FSR(Fault));
	break;
    default:
	DbgPrinter("Invalid seL4 fault type.\n");
	break;
    }
}

static inline VOID KiInitializeAsyncContext(IN PTHREAD Thread,
					    IN ULONG AsyncObjId,
					    IN ULONG MsgBufferEnd,
					    IN PVOID SavedMsgBuf,
					    OUT PASYNC_CONTEXT AsyncCtx)
{
    assert(AsyncObjId <= Thread->AsyncObjMaxId);
    Thread->AsyncContexts[AsyncObjId] = AsyncCtx;
    AsyncCtx->AsyncObjId = AsyncObjId;
    AsyncCtx->Thread = Thread;
    AsyncCtx->MsgBufferEnd = MsgBufferEnd;
    AsyncCtx->SavedMsgBufSize = MsgBufferEnd;
    AsyncCtx->SavedMsgBuf = SavedMsgBuf;
    ObReferenceObjectByPointer(Thread);
}

/* async.c */
ULONG KiDeliverApc(IN PTHREAD Thread,
		   IN ULONG MsgBufOffset,
		   OUT BOOLEAN *MoreToCome);

/* bugcheck.c */
NTSTATUS KiInitBugCheck();
VOID KiHaltSystem(IN PCSTR Format, ...);
NTSTATUS KeSetThreadPriority(IN MWORD ThreadCap,
			     IN THREAD_PRIORITY Priority);

#define HALT_IF_ERR(Expr)	{NTSTATUS Error = (Expr); if (!NT_SUCCESS(Error)) { \
	    KiHaltSystem("Unrecoverable error at %s @ %s line %d: Error Code 0x%x. System halted.\n", \
			 __func__, __FILE__, __LINE__, Error);}}

/* services.c */
IPC_ENDPOINT KiExecutiveServiceEndpoint;
NOTIFICATION KiExecutiveServiceNotification;
LIST_ENTRY KiReadyThreadList;
NTSTATUS KiBindNotificationToThread(IN MWORD ThreadCap,
				    IN MWORD NotificationCap);
NTSTATUS KiAsyncContinue(IN PASYNC_CONTEXT AsyncContext);
NTSTATUS KiInitExecutiveServices();
VOID KiDispatchExecutiveServices();

/* timer.c */
extern ULONG KiX86TscFreqInMHz;
VOID KiSignalExpiredTimerList();
VOID KiUpdateUserSharedTimeData();
NTSTATUS KiInitTimer();

/* Remove the timer from the timer queue. Note that you normally should
 * call KeUninitializeTimer instead, which will take care of properly signaling
 * threads that are still waiting on it. This is only used by the async context
 * freeing routine to remove the WaitTimer of the async context object. */
static inline VOID KiRemoveTimer(IN PTIMER Timer)
{
    RemoveEntryList(&Timer->ListEntry);
}

/* arch/context.c */
VOID KiDumpThreadContext(IN PTHREAD_CONTEXT Context,
			 IN KI_DBG_PRINTER DbgPrinter);
VOID KiPopulateUserExceptionContext(IN PCONTEXT UserCtx,
				    IN PTHREAD_CONTEXT Ctx);
