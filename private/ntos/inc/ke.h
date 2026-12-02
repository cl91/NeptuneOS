#pragma once

#include <nt.h>
#include <sel4/sel4.h>
#include <printf.h>
#include <util.h>
#include <intrin.h>
#include <timesvc.h>
#include "mm.h"

#define NTOS_KE_TAG			(EX_POOL_TAG('n','t','k','e'))

/* Size of the TLS section of the NTOS root task image */
#define NTOS_TLS_AREA_SIZE		(64)

/* GCC assumes that stack is always 16-byte aligned before calling a function
 * (before the return address is pushed onto the stack). Do not change this. */
#define GCC_STACK_ALIGNMENT		(16)

struct _THREAD;
struct _SYSTEM_THREAD;
struct _ASYNC_CONTEXT;

typedef enum _THREAD_PRIORITY {
    PASSIVE_LEVEL = 1,
    DISPATCH_LEVEL = 2,
    SYSTEM_SERVICE_LEVEL = 3,	/* The NT Executive service thread must run at a higher
				 * level than all drivers and clients processes. The IRP
				 * processing logic in wdm.dll requires this. */
    DEVICE_INTERRUPT_MIN_LEVEL = 4,
    IO_TIMER_SERVICE_LEVEL = 253,
    TIMER_INTERRUPT_LEVEL = 254,
    BUGCHECK_LEVEL = 255
} THREAD_PRIORITY;

#define LoopOverUntyped(cap, desc, bootinfo)				\
    for (MWORD cap = bootinfo->untyped.start;				\
	 cap < bootinfo->untyped.end; cap++)				\
	for (seL4_UntypedDesc *desc =					\
		 &bootinfo->untypedList[cap - bootinfo->untyped.start]; \
	     desc != NULL; desc = NULL)

#define KEDBG_PROCESS_TO_FILENAME(Process)				\
    ({									\
	assert(Process);						\
	PSECTION Section = Process->ImageSection;			\
	assert(Section);						\
	assert(Section->Flags.Image);					\
	PIMAGE_SECTION_OBJECT Image = Section->ImageSectionObject;	\
	assert(Image);							\
	PIO_FILE_CONTROL_BLOCK Fcb = Image->Fcb;			\
	assert(Fcb);							\
	PCSTR FileName = Fcb->FileName;					\
	assert(FileName);						\
	FileName;							\
    })

#define KEDBG_THREAD_TO_FILENAME(Thread)	\
    ({						\
	PPROCESS Process = Thread->Process;	\
	assert(Process);			\
	KEDBG_PROCESS_TO_FILENAME(Process);	\
    })

/*
 * IPC Endpoint
 */
typedef struct _IPC_ENDPOINT {
    CAP_TREE_NODE TreeNode;	/* Must be first member */
} IPC_ENDPOINT, *PIPC_ENDPOINT;

#define ENDPOINT_RIGHTS_RECV		seL4_CanRead
#define ENDPOINT_RIGHTS_SEND		seL4_CanWrite
#define ENDPOINT_RIGHTS_SEND_GRANTREPLY	seL4_CapRights_new(1, 0, 0, 1)

static inline VOID KeInitializeIpcEndpoint(IN PIPC_ENDPOINT Self,
					   IN PCNODE CSpace,
					   IN MWORD Cap,
					   IN MWORD Badge)
{
    assert(Self != NULL);
    assert(CSpace != NULL);
    MmInitializeCapTreeNode(&Self->TreeNode, CAP_TREE_NODE_ENDPOINT, Cap,
			    CSpace, NULL);
    Self->TreeNode.Badge = Badge;
}

static inline VOID KeUninitializeIpcEndpoint(IN PIPC_ENDPOINT Endpoint)
{
    MmUninitializeCapTreeNode(&Endpoint->TreeNode);
}

NTSTATUS KeCreateEndpointEx(IN PIPC_ENDPOINT Endpoint,
			    IN PCNODE CNode);

static inline NTSTATUS KeCreateEndpoint(IN PIPC_ENDPOINT Endpoint)
{
    extern CNODE MiNtosCNode;
    return KeCreateEndpointEx(Endpoint, &MiNtosCNode);
}

static inline NTSTATUS KeDeriveEndpoint(IN PIPC_ENDPOINT Endpoint,
					IN PCNODE CNode,
					IN PIPC_ENDPOINT Original,
					IN seL4_CapRights_t Rights,
					IN MWORD Badge)
{
    KeInitializeIpcEndpoint(Endpoint, CNode, 0, 0);
    NTSTATUS Status = MmCapTreeDeriveBadgedNode(&Endpoint->TreeNode,
						&Original->TreeNode,
						Rights, Badge);
    if (!NT_SUCCESS(Status)) {
	KeUninitializeIpcEndpoint(Endpoint);
    }
    return Status;
}

VOID KeDestroyEndpoint(IN PIPC_ENDPOINT Endpoint);

/*
 * Notification Object
 */
typedef struct _NOTIFICATION {
    CAP_TREE_NODE TreeNode;	/* Must be first member */
} NOTIFICATION, *PNOTIFICATION;

static inline VOID KeInitializeNotification(IN PNOTIFICATION Self,
					    IN PCNODE CNode,
					    IN MWORD Cap,
					    IN MWORD Badge)
{
    assert(Self != NULL);
    assert(CNode != NULL);
    MmInitializeCapTreeNode(&Self->TreeNode, CAP_TREE_NODE_NOTIFICATION, Cap,
			    CNode, NULL); /* Parent will be set when retyping */
    Self->TreeNode.Badge = Badge;
}

static inline NTSTATUS KeCreateNotificationEx(IN PNOTIFICATION Notification,
					      IN PCNODE CNode)
{
    PUNTYPED Untyped = NULL;
    RET_ERR(MmRequestUntyped(seL4_NotificationBits, &Untyped));
    assert(Untyped != NULL);
    KeInitializeNotification(Notification, CNode, 0, 0);
    RET_ERR_EX(MmRetypeIntoObject(Untyped, seL4_NotificationObject,
				  seL4_NotificationBits,
				  &Notification->TreeNode),
	       {
		   MmReleaseUntyped(Untyped);
		   MmUninitializeCapTreeNode(&Notification->TreeNode);
	       });
    return STATUS_SUCCESS;
}

static inline NTSTATUS KeCreateNotification(IN PNOTIFICATION Notification)
{
    extern CNODE MiNtosCNode;
    return KeCreateNotificationEx(Notification, &MiNtosCNode);
}

static inline NTSTATUS KeDeriveNotification(IN PNOTIFICATION Notification,
					    IN PCNODE CNode,
					    IN PNOTIFICATION Original,
					    IN MWORD Badge)
{
    KeInitializeNotification(Notification, CNode, 0, 0);
    NTSTATUS Status = MmCapTreeDeriveBadgedNode(&Notification->TreeNode,
						&Original->TreeNode,
						seL4_AllRights, Badge);
    if (!NT_SUCCESS(Status)) {
	MmUninitializeCapTreeNode(&Notification->TreeNode);
    }
    return Status;
}

/*
 * This destroys the notification object but does not free the pool memory.
 *
 * IMPORTANT: The notification being destroyed cannot have any derived cap.
 */
static inline VOID KeDestroyNotification(IN PNOTIFICATION Notification)
{
    assert(Notification != NULL);
    assert(!MmCapTreeNodeHasChildren(&Notification->TreeNode));
    /* Detach the cap node from the cap derivation tree and its CNode and
     * release its parent untyped (if any) */
    MmCapTreeDeleteNode(&Notification->TreeNode);
}

static inline VOID KeWaitOnNotification(IN PNOTIFICATION Notification)
{
    seL4_Wait(Notification->TreeNode.Cap, NULL);
}

static inline VOID KeSignalNotification(IN PNOTIFICATION Notification)
{
    seL4_Signal(Notification->TreeNode.Cap);
}

#if defined(_M_IX86) || defined(_M_AMD64)
/*
 * X86 IO Port
 */
typedef struct _X86_IOPORT {
    CAP_TREE_NODE TreeNode; /* Must be first member */
    USHORT PortNum;	    /* Port number */
    USHORT Count;	    /* This equals port size in bytes. */
    LIST_ENTRY Link;	    /* Links all enabled ports of a process */
} X86_IOPORT, *PX86_IOPORT;
#endif

/*
 * IRQ Handler
 */
typedef struct _IRQ_HANDLER {
    CAP_TREE_NODE TreeNode;	/* Must be first member */
    MWORD Irq;			/* Vector in the raw interrupt resource */
    MWORD Vector;		/* Vector in the translated interrupt resource */
    union {
	struct {
	    ULONG Polarity : 1;	/* High == 0. Low == 1 */
	    ULONG Level : 1;	/* Edge-triggered = 0. Level-sensitive = 1 */
	    ULONG Msi : 1;	/* Whether the interrupt is a message interrupt */
	    ULONG Bus : 8;	/* Only valid if interrupt is a message interrupt */
	    ULONG Device : 5;	/* Only valid if interrupt is a message interrupt */
	    ULONG Function : 3;	/* Only valid if interrupt is a message interrupt */
	};
	ULONG Word;
    } Config;
    MWORD Message;		/* Only valid if interrupt is a message interrupt */
} IRQ_HANDLER, *PIRQ_HANDLER;

/*
 * Asynchronous routine helpers
 *
 * (This is inspired by protothread [1] and async.h from naasking [2].)
 *
 * IMPORTANT NOTE: Be careful with async functions. Local variables are not
 * preserved when async functions are suspended and resumed unless defined
 * via ASYNC_BEGIN!
 *
 * RULES:
 *
 * 1. AWAIT, AWAIT_IF, ASYNC_YIELD, ASYNC_BEGIN and ASYNC_END should
 *    always be in the outermost scope explicitly. In other words, the following
 *    is strictly forbidden:
 *        if (...) {
 *            AWAIT(...);
 *        }
 *    This is a programming error: the if-condition is a no-op and the AWAIT
 *    statement is always evaluated. Unfortunately the compiler cannot catch this.
 *    Instead, use AWAIT_IF if you want to await conditionally.
 *
 * 2. Use the ASYNC_BEGIN macro to define local variables that need to be saved
 *    when the async function suspends. The local variables defined this way will
 *    be restored when the async function resumes. Note that since this restoration
 *    happens after the body of the await statement has returned, you should NOT
 *    pass local variables defined inside the ASYNC_BEGIN macro as OUT or IN OUT
 *    variables of another async function. In other words, suppose we have the
 *    following async function:
 *
 *        VOID AsyncFcn(IN ASYNC_STATE AsyncState,
 *                      OUT ULONG *pVar);
 *
 *    and (in another async function) we tried to pass an async local variable
 *    to it as an OUT variable and wait for it to complete:
 *
 *        ASYNC_BEGIN(AsyncState, Thread, Locals, {
 *            ULONG Var;
 *        });
 *        AWAIT(Status, AsyncFcn, AsyncState, Locals, &Locals.Var);
 *
 *    THIS IS INCORRECT! This is due to the fact that Locals.Var gets overwritten
 *    by the variable restoration macro _ASYNC_RESTORE_LOCALS (see below), as
 *    soon as the AsyncFcn has returned.
 *
 *    The correct way is to achieve this is to define Var as an ordinary variable
 *    outside the ASYNC_BEGIN macro:
 *
 *        ULONG Var;
 *        AWAIT(State, AsyncFcn, AsyncState, Locals, &Var);
 *
 *    and manually save and restore Var if it is needed to survive another AWAIT
 *    call.
 *
 * 3. Use ASYNC_RETURN when you need to return a status from an async function.
 *    Simply using the C return statement is INCORRECT!
 *
 * 4. You must end all async function with ASYNC_END. Otherwise it won't compile.
 *
 * 5. If an async await returned STATUS_ASYNC_CANCELED, you must perform any
 *    necessary cleanups and return the same status code immediately. You must NOT
 *    do any further async waits. The system bugchecks if a service routine returns
 *    anything other than STATUS_ASYNC_CANCELED when an async context is being torn
 *    down.
 *
 * HOW THIS WORKS:
 *
 * When the NTOS server gets a client NTAPI request, it is often the case that
 * the request cannot be immediately satisfied. For instance, the client may
 * request to read a file into a buffer, but the file hasn't yet been read from
 * the disk. We do not want to wait synchronously for the driver process to
 * complete the read since (1) this incurs a process switch which is costly
 * and (2) more importantly, a misbehaving driver may never complete the read,
 * thus locking the entire system.
 *
 * Instead we save the current state of the system service handler function
 * into a designated place in the thread's THREAD object, and add the thread
 * to the relevant wait queue to suspend the execution of the currently running
 * system service handler function, such that in the future when the driver
 * process does complete the read request, the system service handler function
 * can be resumed and can complete the request this time.
 *
 * Since a system service handler may invoke multiple asynchronous subroutines,
 * it is necessary for the benefit of readability to devise a way to automate
 * the writing of boilerplate asynchronous state management code. The basic idea
 * is for any function that can be called asynchronously, we add an additional
 * IN parameter of type ASYNC_STATE as the first parameter of the function. This
 * parameter keeps track of the progress that the asynchronous subroutine has made
 * up till the point that it must block. When the async function needs to block and
 * wait for the completion of an external event, it returns the line number from
 * which future resumption of execution should start, as well as a special status
 * indicating that the subroutine has blocked asynchronously. By examining the
 * asynchronous state, future invocation of the same asynchronous subroutine can
 * determine where its last execution has been and resume from there. Since an
 * asynchronous function may invoke other asynchronous routines (or itself), the
 * status of all asynchronous functions form a stack, ie. the ASYNC_STATE struct.
 *
 * [1] http://dunkels.com/adam/pt/
 * [2] https://github.com/naasking/async.h
 */

#define ASYNC_MAX_CALL_STACK	(256 * sizeof(MWORD))

/*
 * Starting from the top level function (ie. a service handler), all
 * async function calls push onto the top of the ASYNC_STACK their
 * own async status word (ie. line number from which to resume execution),
 * followed by the local variables that must be preserved across async calls.
 * At the entry of the service handler, StackTop is 0, indicating that the
 * stack is empty.
 */
typedef struct _ASYNC_STACK {
    CHAR Stack[ASYNC_MAX_CALL_STACK];
} ASYNC_STACK, *PASYNC_STACK;

/*
 * For each async function, it takes an async state parameter which records
 * the async stack top of the current call frame. At the entry of the service
 * handler, StackTop is 0, indicating that the stack is empty.
 *
 * NOTE: An async state is function-scope and represents the current call frame.
 * It should always be passed as value and should never be passed as pointer.
 */
typedef struct _ASYNC_STATE {
    struct _ASYNC_CONTEXT *AsyncContext; /* Defined in ps.h */
    ULONG StackTop; /* Points to the async status of the current call frame */
} ASYNC_STATE;

#define KI_DEFINE_INIT_ASYNC_STATE(State, Ctx)		\
    ASYNC_STATE State = {				\
	.AsyncContext = (Ctx),				\
	.StackTop = 0					\
    }

/*
 * The following macros that start with an underscore shall never be
 * called directly.
 */
#define _ASYNC_GET_MACRO(_1, _2, _3, _4, NAME, ...) NAME
#define _ASYNC_GET_FRAME(State)						\
    ((PASYNC_STACK_FRAME)((MWORD)&((State).AsyncContext->AsyncStack) +	\
			  (State).StackTop - sizeof(ASYNC_STACK_FRAME)))
#define _ASYNC_GET_NEXT_FRAME(State)					\
    ((PASYNC_STACK_FRAME)((MWORD)&((State).AsyncContext->AsyncStack)	\
			  + (State).StackTop))
#define _ASYNC_GET_LINENUM(State)		\
    (_ASYNC_GET_FRAME(State)->LineNum)
#define _ASYNC_GET_LOCALS(State)		\
    (_ASYNC_GET_FRAME(State)->Locals)
#define _ASYNC_DEFINE_THREAD(State, _Thread)				\
    UNUSED PTHREAD _Thread = (State).AsyncContext->Thread;		\
    assert(_Thread);							\
    assert(_Thread->Process);						\
    assert(_Thread->AsyncContexts[(State).AsyncContext->AsyncObjId] ==	\
	   (State).AsyncContext)
#define _ASYNC_BEGIN_NO_LOCALS(State, _Thread)				\
    _ASYNC_DEFINE_THREAD(State, _Thread);				\
    typedef struct POINTER_ALIGNMENT _ASYNC_STACK_FRAME {		\
	ULONG LineNum;							\
	ULONG Size;							\
    } ASYNC_STACK_FRAME, *PASYNC_STACK_FRAME
#define _ASYNC_BEGIN_LOCALS(State, _Thread, _Locals, Vars)		\
    _ASYNC_DEFINE_THREAD(State, _Thread);				\
    struct POINTER_ALIGNMENT _ASYNC_SAVED_LOCALS Vars _Locals;		\
    typedef struct POINTER_ALIGNMENT _ASYNC_STACK_FRAME {		\
	ULONG LineNum;							\
	ULONG Size;							\
	struct POINTER_ALIGNMENT _ASYNC_SAVED_LOCALS Locals;		\
    } ASYNC_STACK_FRAME, *PASYNC_STACK_FRAME;				\
    _Locals = _ASYNC_GET_NEXT_FRAME(State)->Locals
#define _ASYNC_BEGIN_TAIL_NO_LOCALS(State, Thread)
#define _ASYNC_BEGIN_TAIL_LOCALS(State, Thread, Locals, Vars)	\
    memset(&(Locals), 0, sizeof(Locals))
/* This flag is OR-ed with the line number to indicate that the async
 * operation is being canceled. */
#define _ASYNC_CANCELED_FLAG (0x80000000UL)
/* We define an unused typedef below so in non-async functions we can
 * generate an error if certain macros (RET_ERR, RET_ERR_EX) are used */
#define _ASYNC_BEGIN_COMMON(State, ...)					\
    typedef ASYNC_STACK_FRAME __ASYNC_RETURN_CHECK_HELPER;		\
    _ASYNC_GET_NEXT_FRAME(State)->Size = sizeof(ASYNC_STACK_FRAME);	\
    (State).StackTop += sizeof(ASYNC_STACK_FRAME);			\
    ASYNC_DUMP(State);							\
    switch (_ASYNC_GET_LINENUM(State)) {				\
    case _ASYNC_CANCELED_FLAG:						\
    case 0: {
/* This is magic! */
#define _ASYNC_MAKE_EMPTY_ARG_			,
#define _ASYNC_GET_SECOND_ARG(_0, _1, ...)	_1
#define _ASYNC_DEFERRED_EXPAND(_0, ...)		\
    _ASYNC_GET_SECOND_ARG(_0, __VA_ARGS__)
#define _ASYNC_SAVE_LOCALS(State, Locals)				\
    _ASYNC_DEFERRED_EXPAND(_ASYNC_MAKE_EMPTY_ARG##Locals,		\
			   _ASYNC_GET_LOCALS(State) = Locals, )
#define _ASYNC_RESTORE_LOCALS(State, Locals)			\
    _ASYNC_DEFERRED_EXPAND(_ASYNC_MAKE_EMPTY_ARG##Locals,	\
			   Locals = _ASYNC_GET_LOCALS(State), )

/**
 * Walk the async stack
 */
#define ASYNC_WALK_STACK(StackPtr, AsyncStack, StackTop, Frame, Ops)	\
    for (ULONG StackPtr = 0; StackPtr < (StackTop); ) {			\
	struct POINTER_ALIGNMENT {					\
	    ULONG LineNum;						\
	    ULONG Size;							\
	} *Frame = (PVOID)(&(AsyncStack).Stack[StackPtr]);		\
	Ops;								\
	if (Frame->Size) {						\
	    StackPtr += Frame->Size;					\
	} else {							\
	    break;							\
	}								\
    }

/**
 * Dump the async state of the function
 */
#ifdef CONFIG_DEBUG_BUILD
#define ASYNC_DUMP(State)						\
    {									\
	PTHREAD Thread = (State).AsyncContext->Thread;			\
	DbgTrace("Async state for thread %s|%p: Stack top %d. "		\
		 "Async stack:", KEDBG_THREAD_TO_FILENAME(Thread),	\
		 Thread, (State).StackTop);				\
	ASYNC_WALK_STACK(StackPtr, (State).AsyncContext->AsyncStack,	\
			 (State).StackTop, Frame, {			\
		DbgPrint(" (FS %d LN %d)",				\
			 Frame->Size, Frame->LineNum);			\
		assert(Frame->Size);					\
	    });								\
    }									\
    DbgPrint("\n")
#else
#define ASYNC_DUMP(State)
#endif

/**
 * Mark the start of an async subroutine
 *
 * There are two valid syntax:
 *
 *   Without defining local variables:
 *     ASYNC_BEGIN(AsyncState, Thread);
 *     @param AsyncState The current async state
 *
 *   Defining local variables:
 *     ASYNC_BEGIN(AsyncState, Thread, Locals, {
 *         ULONG Local1;
 *         ULONG Local2;
 *         ...
 *     });
 *     @param AsyncState The current async state
 *     @param Locals The local variables that are saved across async calls
 */
#define ASYNC_BEGIN(...)						\
    _ASYNC_GET_MACRO(__VA_ARGS__, _ASYNC_BEGIN_LOCALS, ,		\
		     _ASYNC_BEGIN_NO_LOCALS)(__VA_ARGS__);		\
    _ASYNC_BEGIN_COMMON(__VA_ARGS__);					\
    _ASYNC_GET_MACRO(__VA_ARGS__, _ASYNC_BEGIN_TAIL_LOCALS, ,		\
		     _ASYNC_BEGIN_TAIL_NO_LOCALS)(__VA_ARGS__)

/**
 * Check that we are inside an ASYNC_BEGIN ASYNC_END block
 */
#define COMPILE_CHECK_ASYNC_FRAME_SIZE					\
    { compile_assert(ERROR_YOU_MUST_USE_NON_ASYNC_RETURN,		\
		     sizeof(__ASYNC_RETURN_CHECK_HELPER) ==		\
		     sizeof(ASYNC_STACK_FRAME)); }

/**
 * Return a status from the async function.
 *
 * IMPORTANT: You must use ASYNC_RETURN to return from an async function.
 *    Simply writing "return Status;" is INCORRECT!
 */
#define ASYNC_RETURN(State, Status)					\
    COMPILE_CHECK_ASYNC_FRAME_SIZE;					\
    assert(!IS_ASYNC_STATUS(Status));					\
    memset(_ASYNC_GET_FRAME(State), 0, sizeof(ASYNC_STACK_FRAME));	\
    return Status;

/**
 * Use these instead of RET_ERR and RET_ERR_EX inside async functions
 */
#define ASYNC_RET_ERR_EX(State, Expr, OnError)				\
    COMPILE_CHECK_ASYNC_FRAME_SIZE;					\
    {									\
	NTSTATUS Status = (Expr);					\
	if (!NT_SUCCESS(Status)) {					\
	    DbgPrint("Expression %s in function %s @ %s:%d returned"	\
		     " error 0x%x\n",					\
		     #Expr, __func__, __FILE__, __LINE__, Status);	\
	    {OnError;}							\
	    ASYNC_RETURN(State, Status);				\
	}								\
    }
#define ASYNC_RET_ERR(State, Expr)	ASYNC_RET_ERR_EX(State, Expr, {})

/**
 * Mark the end of a async subroutine.
 * @param state The async state of the current function.
 * @param status The NTSTATUS to return to the caller. Must not be an
 *        async status.
 */
#define ASYNC_END(State, Status)				\
    ASYNC_RETURN(State, Status); }				\
    default:							\
    KeBugCheckMsg("BUGBUG! Async function error.\n");		\
    return STATUS_UNSUCCESSFUL; }

/**
 * Check if async subroutine is done
 * @param status The NTSTATUS returned by the async function
 */
static inline BOOLEAN KiAsyncIsDone(IN NTSTATUS Status)
{
    return Status != STATUS_ASYNC_PENDING;
}

/**
 * Wait for the completion of the asynchronous function
 *
 * @param Status Return status if the wait is resumed.
 *               STATUS_ASYNC_CANCELED if the wait is canceled.
 * @param Func Function to call
 * @param State Async state of the current function
 * @param Locals Saved local variables declared in ASYNC_BEGIN.
 *        If empty, use _
 *
 * Examples:
 *     AWAIT(Status, KeWaitForSingleObject, AsyncState, Locals, ...)
 *   If no local variables are being saved, use _ in place of Locals:
 *     AWAIT(Status, KeWaitForSingleObject, AsyncState, _, ...)
 *
 * Note if STATUS_ASYNC_CANCELED is returned (meaning an async context
 * is in the process of being destroyed), you must perform any
 * necessary cleanups and return the same status code immediately. You
 * must NOT do any further async waits. The system bugchecks if a service
 * routine returns STATUS_ASYNC_PENDING when an async context is being
 * torn down.
 *
 * A note about __LINE__: It doesn't matter if the macro definition is
 * written in multiple lines. One might wonder if the macro invocations
 * should be written in the same line. Compilers can differ greatly
 * in terms of what the __LINE__ macro expands to. For instance, see
 * this bug report [1]. That being said, as long as it is consistent
 * there should be no problem writing AWAIT macro invocations in multiple
 * lines since the async functions never cross process boundary and are
 * always compiled with the same compiler.
 *
 * [1] https://gcc.gnu.org/bugzilla/show_bug.cgi?id=94535
 */
#define AWAIT(Status, Func, State, Locals, ...)				\
    _ASYNC_SAVE_LOCALS(State, Locals);					\
    } case __LINE__: case __LINE__ | _ASYNC_CANCELED_FLAG: {		\
    if (!KiAsyncIsDone(Status = Func(State __VA_OPT__(,) __VA_ARGS__)))	\
	return _KI_ASYNC_YIELD(State, __LINE__);			\
    _ASYNC_RESTORE_LOCALS(State, Locals)

/**
 * IMPORTANT: You MUST use the following macros, AWAIT_IF if you want to await
 * conditionally. Enclosing the AWAIT statement in an if-statement is INCORRECT!
 */
#define AWAIT_IF(Cond, Status, Func, State, Locals, ...)		\
    if (Cond) {								\
	_ASYNC_SAVE_LOCALS(State, Locals);				\
    case __LINE__: case __LINE__ | _ASYNC_CANCELED_FLAG:		\
	if (!KiAsyncIsDone(Status =					\
			   Func(State __VA_OPT__(,) __VA_ARGS__)))	\
	    return _KI_ASYNC_YIELD(State, __LINE__);			\
	_ASYNC_RESTORE_LOCALS(State, Locals);				\
    } } {

/**
 * Yield execution
 */
#define ASYNC_YIELD(State, Locals, CancelOps)	\
    _ASYNC_SAVE_LOCALS(State, Locals);		\
    return _KI_ASYNC_YIELD(State, __LINE__);	\
    } case __LINE__ | _ASYNC_CANCELED_FLAG: {	\
	_ASYNC_RESTORE_LOCALS(State, Locals);	\
	CancelOps;				\
	return STATUS_ASYNC_CANCELED;		\
    } case __LINE__: {				\
    _ASYNC_RESTORE_LOCALS(State, Locals);

/* bugcheck.c */
VOID KeBugCheckMsg(IN PCSTR Format, ...) __attribute__ ((format(printf, 1, 2)));

static inline VOID KiCheckAsyncStack(IN ASYNC_STATE State)
{
    if (State.StackTop <= 0) {
	KeBugCheckMsg("BUGBUG Async call stack underflow.\n");
    }
    if (State.StackTop >= ASYNC_MAX_CALL_STACK) {
	KeBugCheckMsg("BUGBUG Async call stack overflow.\n");
    }
}

/*
 * Record the line number from which to resume the async function and
 * return async pending status.
 */
#define _KI_ASYNC_YIELD(State, LineNum)				\
    (KiCheckAsyncStack(State),					\
     _ASYNC_GET_LINENUM(State) = LineNum,			\
     STATUS_ASYNC_PENDING)

/*
 * Synchronization Primitives
 *
 * A client thread can block on a number of kernel objects known as
 * the dispatcher objects. When a client thread blocks on a dispatcher
 * object the system service handler returns STATUS_ASYNC_PENDING and
 * the system executive dispatcher saves the reply capability (generated
 * by the seL4 microkernel) into the THREAD object, and simply moves
 * on to the next system service message. The thread is effectively
 * suspended until a later time when the NTOS server replies to the
 * saved reply capability.
 *
 * KeWaitForSingleObject() and KeWaitForMultipleObjects() add the the
 * dispatcher header to the thread's root wait block, which represents
 * a boolean formula that must be satisfied for the thread to wake up.
 * When a dispatcher object is signaled later, the root wait block is
 * evaluated and if it is satisfied, the thread is added to the ready
 * thread list and resumed by the executive service dispatcher.
 */
typedef struct _DISPATCHER_HEADER {
    LIST_ENTRY WaitBlockList;	/* List of KWAIT_BLOCK satisfied when this
				 * dispatcher object is signaled. */
    LONG SignalState;		/* If greater than zero, this dispatcher
				 * object is in the signaled state. */
    LONG Limit;			/* Maximal signal state this object supports. */
    EVENT_TYPE EventType;
} DISPATCHER_HEADER, *PDISPATCHER_HEADER;

FORCEINLINE VOID KeInitializeDispatcherHeader(IN PDISPATCHER_HEADER Header,
					      IN EVENT_TYPE EventType,
					      IN LONG Limit)
{
    assert(Limit > 0);
    assert(Header != NULL);
    InitializeListHead(&Header->WaitBlockList);
    Header->EventType = EventType;
    Header->SignalState = 0;
    Header->Limit = Limit;
}

VOID KeSignalDispatcherObject(IN PDISPATCHER_HEADER Dispatcher);
VOID KeDetachDispatcherObject(IN PDISPATCHER_HEADER Header);

/*
 * A wait block represents a boolean condition that is satisfied when a dispatcher
 * object is signaled. Wait blocks form a boolean formula via logical disjunction
 * (or) and logical conjunction (and). The WaitType member determines whether a
 * given wait block is a conjunction (WaitAll) or a disjunction (WaitAny) of its
 * dispatcher object with the Next member (if Next is NULL, it is simply ignored).
 * When an async context requests to wait on a boolean condition, the KeWaitFor*
 * routines construct the wait block tree that represents the boolean formula that
 * must be satisfied for the async context to wake up. The root wait block of this
 * boolean formula is stored in the ASYNC_CONTEXT structure, to which all wait blocks
 * in the tree points. Once this boolean formula is satisfied, the system resumes
 * the async context. Depending on whether the thread is configured to be executing
 * in synchronous or asynchronous mode, the resumption of the async context will
 * lead either to the resumption of the system service handler (in the synchronous
 * case), or to the queuing of an APC notifying the thread of execution continuation.
 *
 * A schematic diagram is as follows. Here Async0 has a single term in its boolean
 * formula, while Async1 has several.
 *
 *                               |------------------------|
 *     |---------------|         |   |----------------|   |
 *     |   ASYNC CTX0  |         |   |   ASYNC CTX1   |   |
 *     | RootWaitBlock |         |   |  RootWaitBlock |   |
 *     |---------------|         |   |----------------|   |
 *     | Type=WaitAny  |         |   |  Type=WaitAll  |   |(DispatcherLink)
 * |-->| DispatcherLink|>--------|   | DispatcherLink |   |--------------|
 * |   |  Dispatcher   |>-|  |-------|   Dispatcher   |                  |
 * |   |   Next = nil  |  |  |       |     Next       |--->|----------|  |
 * |   |---------------|  |  |       |----------------|    | WaitBlock|  |
 * |                |-----|  |                          |-<|Dispatcher|<-|
 * |(DisptchLnk)    |        |(Dispatcher)              |  |   Link   |
 * |---------------\|/----|  |                          |  |   Next   |>----->|----------|
 *     |---------------|  |  |                          |  |Dispatcher|>-|    | WaitBlock|
 * |-->|  DISPATCHER   |<-|--|                          |  |----------|  | |->| DispchLnk|>-----|
 * |   |---------------|  |                             |         |------| |  | Next=nil |      |
 * | ->| WaitBlockList |>-|                             |         |        |  |Dispatcher|>-|   |
 * | | |---------------|         (DispatcherLink)       |         |  |-----|  |----------|  |   |
 * | |--------------------------------------------------|         |  |(DispchLnk)           |   |
 * |                                                              |  |  |---------------|<--|   |
 * |--------------------------------------------------------------|  |  |  DISPATCHER   |       |
 *                    (Dispatcher)                                   |  |---------------|       |
 *                                                                   |-<| WaitBlockList |<------|
 *                                                                      |---------------|
 */
typedef struct _KWAIT_BLOCK {
    struct _ASYNC_CONTEXT *AsyncContext;
    WAIT_TYPE WaitType;
    LIST_ENTRY DispatcherLink; /* List entry for DISPATCHER_HEADER.WaitBlockList */
    PDISPATCHER_HEADER Dispatcher; /* The dispatcher object of this wait block */
    struct _KWAIT_BLOCK *Next; /* The right-side of the logical operator */
} KWAIT_BLOCK, *PKWAIT_BLOCK;

/*
 * A kernel event is simply a dispatcher header with a signal limit of 1.
 *
 * Note: you may wonder why we didn't call it "Executive" Event, since we are
 * in the NTOS executive. The reason is to match WinNT/ReactOS. Additionally,
 * in both the original Windows design and our seL4-based NTOS, the ke component
 * is supposed to be a thin wrapper around native hardward constructs (or seL4
 * constructs in our case), and the ex component contains objects that are
 * implemented using primitives in ke. Since KEVENT is simply a small header,
 * it belongs to ke more than it does ex. Also, in ex there is an EVENT_OBJECT
 * which wraps around KEVENT and expose it to the user space, the name KEVENT
 * is more appropriate here as it emphasizes the ke component.
 */
typedef struct _KEVENT {
    DISPATCHER_HEADER Header;
} KEVENT, *PKEVENT;

static inline VOID KeInitializeEvent(IN PKEVENT Event,
				     IN EVENT_TYPE EventType)
{
    assert(Event != NULL);
    KeInitializeDispatcherHeader(&Event->Header, EventType, 1);
}

static inline VOID KeSetEvent(IN PKEVENT Event)
{
    KeSignalDispatcherObject(&Event->Header);
}

static inline VOID KeResetEvent(IN PKEVENT Event)
{
    Event->Header.SignalState = 0;
}

static inline VOID KePulseEvent(IN PKEVENT Event)
{
    KeSetEvent(Event);
    KeResetEvent(Event);
}

static inline VOID KeUninitializeEvent(IN PKEVENT Event)
{
    /* Signal the event one last time so any thread that is blocked
     * on this event gets resumed. */
    KeSetEvent(Event);
    KeDetachDispatcherObject(&Event->Header);
}

typedef struct _KSEMAPHORE {
    DISPATCHER_HEADER Header;
} KSEMAPHORE, *PKSEMAPHORE;

static inline VOID KeInitializeSemaphore(IN PKSEMAPHORE Semaphore,
					 IN LONG Limit)
{
    assert(Semaphore != NULL);
    KeInitializeDispatcherHeader(&Semaphore->Header, SynchronizationEvent, Limit);
}

static inline VOID KeReleaseSemaphore(IN PKSEMAPHORE Semaphore)
{
    KeSignalDispatcherObject(&Semaphore->Header);
}

static inline VOID KeUninitializeSemaphore(IN PKSEMAPHORE Semaphore)
{
    /* Release the semaphore so any thread that is blocked on waiting for
     * this semaphore gets resumed. */
    KeReleaseSemaphore(Semaphore);
    KeDetachDispatcherObject(&Semaphore->Header);
    Semaphore->Header.SignalState = 0;
}

/*
 * Lightweight mutex, mainly used for protecting concurrent access to data
 * structures by multiple seL4 threads within the NT Executive process. Unlike
 * in Windows, this mutex cannot be taken recursively.
 *
 * Description:
 *
 * The main event loop of the NT Executive runs in a single thread so there is no
 * need to synchronize access to data that are only accessed within the event loop
 * thread (you do need to save the local context when crossing a WAIT statement).
 * However, we DO run our interrupt handlers in their separate thread, and since
 * interrupts can arrive at any time, we must protect the access of shared data
 * shared by the interrupt handlers and the main event loop thread.
 *
 * The following object, KMUTEX, can be used for protecting the timer queue and the
 * expired timer list, since they are accessed by both the timer interrupt handler
 * and the main event loop thread. The main job of the timer interrupt handler is to
 * update the timer tick count and traverse the timer queue and see if any of them
 * expired, and move the expired timer object to the expired timer list. Since the
 * main event loop might be modifying the timer queue and the expired timer list when
 * the timer interrupt is signaled (since timer interrupt thread has a higher priority,
 * it gets to preempt the main event loop thread), without synchronization we would
 * eventually have data corruptions.
 *
 * Our solution is to use a mutex to protect the relevant timer database, and in the
 * timer interrupt handler we will try to acquire the mutex. If it succeeds then we
 * can modify the timer database freely. If mutex acquisition failed, it means that
 * the main event loop thread has acquired the mutex and is modifying the timer lists.
 * In this case we sleep on a notification object which will be signaled by the main
 * event loop once it is done with the timer lists. When we are waken up we attempt
 * to reacquire the mutex, and this process is repeated until we successfully acquired
 * the mutex. Likewise, when the main event loop wants to access the timer database,
 * it will try to acquire the mutex before doing so. On a single processor machine
 * this should always succeed since the timer interrupt thread runs in a higher
 * priority. On a multi-processor machine the timer interrupt thread might be running
 * on a different core, and thus the mutex acquisition may fail. In this case we wait
 * on the notification object for it to be signaled by the timer interrupt thread.
 * Once the code is done with the timer database, the lock will be released.
 */
typedef struct POINTER_ALIGNMENT _KMUTEX {
    NOTIFICATION Notification;	/* Notification object */
    volatile LONG Counter;	/* 0 == Mutex available.
				 * 1 == Lock is held by the main event loop thread.
				 * 2 == Lock is held by the main event loop thread AND
				 *      the timer interrupt handler is sleeping on the
				 *      notification object. */
} KMUTEX, *PKMUTEX;

static inline NTSTATUS KeCreateMutex(IN PKMUTEX Mutex)
{
    assert(Mutex != NULL);
    Mutex->Counter = 0;
    return KeCreateNotification(&Mutex->Notification);
}

/*
 * Acquire the lock. If the lock is free, simply acquire the lock and return.
 * If the lock has already been acquired by another thread, wait on the notification
 * object.
 */
static inline VOID KeAcquireMutex(IN PKMUTEX Mutex)
{
    assert(Mutex != NULL);
    if (InterlockedIncrement(&Mutex->Counter) != 1) {
	KeWaitOnNotification(&Mutex->Notification);
    }
}

/*
 * Release the mutex that is previously acquired. Note that you must only call
 * this function after you have acquired the mutex. On debug build we assert if
 * this has not been enforced.
 */
static inline VOID KeReleaseMutex(IN PKMUTEX Mutex)
{
    assert(Mutex != NULL);
    LONG Counter = InterlockedDecrement(&Mutex->Counter);
    assert(Counter >= 0);
    if (Counter >= 1) {
	KeSignalNotification(&Mutex->Notification);
    }
}

/*
 * Asynchronous Procedure Call Object
 */
typedef struct _KAPC {
    struct _THREAD *Thread;
    LIST_ENTRY ThreadApcListEntry;
    APC_OBJECT Object;		/* ApcRoutine and ApcContext */
    BOOLEAN Inserted;
} KAPC, *PKAPC;

/*
 * Timer object
 */
typedef struct _TIMER {
    DISPATCHER_HEADER Header;
    ABSOLUTE_COUNTER_TIME DueTime; /* Time stamp counter value at timer due time */
    struct _THREAD *ApcThread;
    LIST_ENTRY ThreadLink; /* List entry for the ApcThread's TimerApcList */
    PTIMER_APC_ROUTINE ApcRoutine; /* Pointer in client address space! */
    PVOID ApcContext;		   /* Pointer in client address space! */
    LIST_ENTRY ListEntry;	/* List entry for KiTimerList */
    union {
	LIST_ENTRY QueueEntry;  /* List entry for KiQueuedTimerList */
	LIST_ENTRY ExpiredListEntry; /* List entry KiExpiredTimerList */
    };
    LONG Period;		/* Periodicity of the timer (in TSC) */
    BOOLEAN State; /* TRUE if timer is set. In this case the timer is either in
		    * KiQueuedTimerList or in KiExpiredTimerList. */
} TIMER, *PTIMER;

/* async.c */
NTSTATUS KeWaitForSingleObject(IN ASYNC_STATE State,
			       IN PDISPATCHER_HEADER DispatcherObject,
			       IN BOOLEAN Alertable,
			       IN OPTIONAL PLARGE_INTEGER TimeOut);
NTSTATUS KeWaitForMultipleObjects(IN ASYNC_STATE State,
				  IN BOOLEAN Alertable,
				  IN WAIT_TYPE WaitType,
				  IN PDISPATCHER_HEADER *DispatcherObjects,
				  IN ULONG DispatcherCount,
				  IN OPTIONAL PLARGE_INTEGER TimeOut);
NTSTATUS KeQueueApcToThread(IN struct _THREAD *Thread,
			    IN PKAPC_ROUTINE ApcRoutine,
			    IN PVOID SystemArgument1,
			    IN PVOID SystemArgument2,
			    IN PVOID SystemArgument3);
BOOLEAN KeRemoveQueuedApc(IN PKAPC Apc);
NTSTATUS KeAllocateDefaultAsyncContext(IN struct _THREAD *Thread);
VOID KeDeallocateThreadAsyncContexts(IN struct _THREAD *Thread);
VOID KeCancelThreadInactiveAsyncContexts(IN struct _THREAD *Thread,
					 IN OPTIONAL struct _ASYNC_CONTEXT *ActiveAsyncCtx);

/* bugcheck.c */
VOID KeBugCheck(IN PCSTR Function,
		IN PCSTR File,
		IN ULONG Line,
		IN ULONG Error);

#define BUGCHECK_IF_ERR(Expr)	{NTSTATUS Error = (Expr); if (!NT_SUCCESS(Error)) { \
	    KeBugCheck(__func__, __FILE__, __LINE__, Error);}}

/* services.c */
struct _IO_DRIVER_OBJECT;
NTSTATUS KeEnableSystemServices(IN struct _THREAD *Thread);
NTSTATUS KeEnableWdmServices(IN struct _THREAD *Thread);
NTSTATUS KeEnableThreadFaultHandler(IN struct _THREAD *Thread);
NTSTATUS KeEnableSystemThreadFaultHandler(IN struct _SYSTEM_THREAD *Thread);
VOID KeDisableThreadServices(IN struct _THREAD *Thread);
NTSTATUS KeEnableDriverServiceNotification(IN PNOTIFICATION Notification,
					   IN PCNODE CNode,
					   IN ULONG SignalGroupIndex);
VOID KeRemoveThreadFromReadyList(IN struct _THREAD *Thread);
NTSTATUS KeLoadThreadContext(IN MWORD ThreadCap,
			     IN PTHREAD_CONTEXT Context);
NTSTATUS KeSetThreadContext(IN MWORD ThreadCap,
			    IN PTHREAD_CONTEXT Context);
NTSTATUS KeDispatchUserException(IN struct _THREAD *Thread,
				 IN ULONG ExceptionCode,
				 IN MWORD ExceptionAddress,
				 IN ULONG NumberOfParameters,
				 IN MWORD ExceptionParameters[]);
BOOLEAN KePtrInSvcMsgBuf(IN MWORD Ptr, IN struct _THREAD *Thread);

#if defined(_M_IX86) || defined(_M_AMD64)
/* ioport.c */
NTSTATUS KeEnableIoPortEx(IN PCNODE CNode,
			  IN USHORT PortNum,
			  IN USHORT Count,
			  IN PX86_IOPORT IoPort);
NTSTATUS KeReadPort8(IN PX86_IOPORT Port,
		     OUT UCHAR *Out);
NTSTATUS KeWritePort8(IN PX86_IOPORT Port,
		      IN UCHAR Data);

static inline NTSTATUS KeEnableIoPort(IN USHORT PortNum,
				      IN USHORT Count,
				      IN PX86_IOPORT IoPort)
{
    extern CNODE MiNtosCNode;
    return KeEnableIoPortEx(&MiNtosCNode, PortNum, Count, IoPort);
}

static inline VOID KeDisableIoPort(IN PX86_IOPORT IoPort)
{
    assert(IoPort->TreeNode.Type == CAP_TREE_NODE_X86_IOPORT);
    MmCapTreeDeleteNode(&IoPort->TreeNode);
}
#endif

/* init.c */
extern ULONG KeProcessorCount;
extern ULONG KeProcessorArchitecture;
extern ULONG KeProcessorLevel;
extern ULONG KeProcessorRevision;
extern ULONG KeFeatureBits;
NTSTATUS KeSetThreadPriority(IN MWORD ThreadCap,
			     IN THREAD_PRIORITY Priority);
NTSTATUS KeDisableFpuForThread(IN MWORD ThreadCap);

/* irq.c */
NTSTATUS KeCreateIrqHandlerCapEx(IN OUT PIRQ_HANDLER IrqHandler,
				 IN PCNODE CNode);
VOID KeDestroyIrqHandler(IN OUT PIRQ_HANDLER IrqHandler);
NTSTATUS KeConnectIrqNotification(IN PIRQ_HANDLER IrqHandler,
				  IN PNOTIFICATION Notification);

NTSTATUS KeCreateIrqHandlerCap(IN OUT PIRQ_HANDLER IrqHandler)
{
    extern CNODE MiNtosCNode;
    return KeCreateIrqHandlerCapEx(IrqHandler, &MiNtosCNode);
}

/* timer.c */
extern SYSTEM_TIME KiInitialSystemTime;
extern ABSOLUTE_COUNTER_TIME KeInitialTimeCounter;
VOID KeInitializeTimer(IN PTIMER Timer,
		       IN TIMER_TYPE Type);
BOOLEAN KeCancelTimer(IN PTIMER Timer);
BOOLEAN KeSetTimer(IN PTIMER Timer,
		   IN SYSTEM_TIME DueTime,
		   IN struct _THREAD *ApcThread,
		   IN PTIMER_APC_ROUTINE TimerApcRoutine,
		   IN PVOID TimerApcContext,
		   IN LONG Period);
VOID KeUninitializeTimer(IN PTIMER Timer);
struct _IO_TIMER;
VOID KeAddIoTimer(IN struct _IO_TIMER *Timer);
VOID KeRemoveIoTimer(IN struct _IO_TIMER *Timer);
NTSTATUS KeEnableIoTimerService(IN PIPC_ENDPOINT Endpoint,
				IN PCNODE CNode,
				IN MWORD IpcBadge);
SYSTEM_TIME KeQuerySystemTime(VOID);
INTERRUPT_TIME KeQueryInterruptTime(VOID);
VOID KePopulateConstantUserSharedTimeData(PKUSER_SHARED_DATA Data);

/* Remove the timer from the timer queue. Note that you normally should
 * call KeUninitializeTimer instead, which will take care of properly signaling
 * threads that are still waiting on it. This is only used by the async context
 * freeing routine to remove the WaitTimer of the async context object. */
static inline VOID KiRemoveTimer(IN PTIMER Timer)
{
    RemoveEntryList(&Timer->ListEntry);
}

/* ../tests/tests.c */
VOID KeRunAllTests(VOID);
