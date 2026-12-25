#include "psp.h"
#include <icif.h>

/*
 * Process Information Classes
 *
 * IMPORTANT: This must match the enum PROCESS_INFORMATION_CLASS in ntpsapi.h
 */
static const INFORMATION_CLASS_INFO PspProcessInfoClass[] = {
    /* ProcessBasicInformation */
    IQS_SAME(PROCESS_BASIC_INFORMATION,
	     ULONG,
	     ICIF_QUERY),

    /* ProcessQuotaLimits */
    IQS_SAME(QUOTA_LIMITS,
	     ULONG,
	     ICIF_QUERY | ICIF_SET | ICIF_SET_SIZE_VARIABLE),

    /* ProcessIoCounters */
    IQS_SAME(IO_COUNTERS,
	     ULONG,
	     ICIF_QUERY),

    /* ProcessVmCounters */
    IQS_SAME(VM_COUNTERS,
	     ULONG,
	     ICIF_QUERY | ICIF_QUERY_SIZE_VARIABLE),

    /* ProcessTimes */
    IQS_SAME(KERNEL_USER_TIMES,
	     ULONG,
	     ICIF_QUERY),

    /* ProcessBasePriority */
    IQS_SAME(KPRIORITY,
	     ULONG,
	     ICIF_SET),

    /* ProcessRaisePriority */
    IQS_SAME(ULONG,
	     ULONG,
	     ICIF_SET),

    /* ProcessDebugPort */
    IQS(ULONG_PTR,
	ULONG,
	HANDLE,
	ULONG,
	ICIF_QUERY | ICIF_SET),

    /* ProcessExceptionPort */
    IQS_SAME(PROCESS_EXCEPTION_PORT,
	     ULONG,
	     ICIF_SET),

    /* ProcessAccessToken */
    IQS_SAME(PROCESS_ACCESS_TOKEN,
	     ULONG,
	     ICIF_SET),

    /* ProcessLdtInformation */
    IQS_SAME(PROCESS_LDT_INFORMATION,
	     ULONG,
	     ICIF_QUERY | ICIF_SET),

    /* ProcessLdtSize */
    IQS_SAME(PROCESS_LDT_SIZE,
	     ULONG,
	     ICIF_SET),

    /* ProcessDefaultHardErrorMode */
    IQS_SAME(ULONG,
	     ULONG,
	     ICIF_QUERY | ICIF_SET),

    /* ProcessIoPortHandlers */
    IQS_SAME(UCHAR,
	     ULONG,
	     ICIF_SET),

    /* ProcessPooledUsageAndLimits */
    IQS_SAME(POOLED_USAGE_AND_LIMITS,
	     ULONG,
	     ICIF_QUERY),

    /* ProcessWorkingSetWatch */
    IQS_SAME(PROCESS_WS_WATCH_INFORMATION,
	     ULONG,
	     ICIF_QUERY | ICIF_SET | ICIF_SET_SIZE_VARIABLE),

    /* ProcessUserModeIOPL is only implemented in x86 */
#if defined (_X86_)
    IQS_NO_TYPE_LENGTH(ULONG,
		       ICIF_SET),
#else
    IQS_NONE,
#endif

    /* ProcessEnableAlignmentFaultFixup */
    IQS(BOOLEAN,
	CHAR,
	BOOLEAN,
	CHAR,
	ICIF_SET),

    /* ProcessPriorityClass */
    IQS(PROCESS_PRIORITY_CLASS,
	ULONG,
	PROCESS_PRIORITY_CLASS,
	CHAR,
	ICIF_QUERY | ICIF_SET),

    /* ProcessWx86Information */
    IQS_SAME(ULONG,
	     ULONG,
	     ICIF_QUERY | ICIF_SET),

    /* ProcessHandleCount */
    IQS_SAME(ULONG,
	     ULONG,
	     ICIF_QUERY),

    /* ProcessAffinityMask */
    IQS_SAME(KAFFINITY,
	     ULONG,
	     ICIF_SET),

    /* ProcessPriorityBoost */
    IQS_SAME(ULONG,
	     ULONG,
	     ICIF_QUERY | ICIF_SET),

    /* ProcessDeviceMap */
    IQS(RTL_FIELD_TYPE(PROCESS_DEVICEMAP_INFORMATION, Query),
	ULONG,
	RTL_FIELD_TYPE(PROCESS_DEVICEMAP_INFORMATION, Set),
	ULONG,
	ICIF_QUERY | ICIF_SET),

    /* ProcessSessionInformation */
    IQS_SAME(PROCESS_SESSION_INFORMATION,
	     ULONG,
	     ICIF_QUERY | ICIF_SET),

    /* ProcessForegroundInformation */
    IQS(CHAR,
	CHAR,
	BOOLEAN,
	CHAR,
	ICIF_SET),

    /* ProcessWow64Information */
    IQS_SAME(ULONG_PTR,
	     ULONG,
	     ICIF_QUERY),

    /* ProcessImageFileName */
    IQS_SAME(UNICODE_STRING,
	     ULONG,
	     ICIF_QUERY | ICIF_QUERY_SIZE_VARIABLE),

    /* ProcessLUIDDeviceMapsEnabled */
    IQS_SAME(ULONG,
	     ULONG,
	     ICIF_QUERY),

    /* ProcessBreakOnTermination */
    IQS_SAME(ULONG,
	     ULONG,
	     ICIF_QUERY | ICIF_SET),

    /* ProcessDebugObjectHandle */
    IQS_SAME(HANDLE,
	     ULONG,
	     ICIF_QUERY),

    /* ProcessDebugFlags */
    IQS_SAME(ULONG,
	     ULONG,
	     ICIF_QUERY | ICIF_SET),

    /* ProcessHandleTracing */
    IQS(PROCESS_HANDLE_TRACING_QUERY,
	ULONG,
	ULONG,
	ULONG,
	ICIF_QUERY | ICIF_SET),

    /* ProcessIoPriority */
    IQS_NONE,

    /* ProcessExecuteFlags */
    IQS_SAME(ULONG,
	     ULONG,
	     ICIF_QUERY | ICIF_SET),

    /* ProcessTlsInformation */
    IQS_NONE,

    /* ProcessCookie */
    IQS_SAME(ULONG,
	     ULONG,
	     ICIF_QUERY),

    /* ProcessImageInformation */
    IQS_SAME(SECTION_IMAGE_INFORMATION,
	     ULONG,
	     ICIF_QUERY),

    /* ProcessCycleTime */
    IQS_NONE,

    /* ProcessPagePriority */
    IQS_NONE,

    /* ProcessInstrumentationCallback */
    IQS_NONE,

    /* ProcessThreadStackAllocation */
    IQS_NONE,

    /* ProcessWorkingSetWatchEx */
    IQS_NONE,

    /* ProcessImageFileNameWin32 */
    IQS_SAME(CHAR,
	     CHAR,
	     ICIF_NONE),

    /* ProcessImageFileMapping */
    IQS_NONE,

    /* ProcessAffinityUpdateMode */
    IQS_NONE,

    /* ProcessMemoryAllocationMode */
    IQS_NONE,
};

/*
 * Thread Information Classes
 *
 * IMPORTANT: This must match the enum THREAD_INFORMATION_CLASS in ntpsapi.h
 */
static const INFORMATION_CLASS_INFO PspThreadInfoClass[] = {
    /* ThreadBasicInformation */
    IQS_SAME(THREAD_BASIC_INFORMATION, ULONG, ICIF_QUERY),

    /* ThreadTimes */
    IQS_SAME(KERNEL_USER_TIMES, ULONG, ICIF_QUERY),

    /* ThreadPriority */
    IQS_SAME(KPRIORITY, ULONG, ICIF_SET),

    /* ThreadBasePriority */
    IQS_SAME(LONG, ULONG, ICIF_SET),

    /* ThreadAffinityMask */
    IQS_SAME(KAFFINITY, ULONG, ICIF_SET),

    /* ThreadImpersonationToken */
    IQS_SAME(HANDLE, ULONG, ICIF_SET),

    /* ThreadDescriptorTableEntry is not supported on Neptune OS */
    IQS_NONE,

    /* ThreadEnableAlignmentFaultFixup */
    IQS(CHAR, CHAR, BOOLEAN, UCHAR, ICIF_SET),

    /* ThreadEventPair_Reusable */
    IQS_NONE,

    /* ThreadQuerySetWin32StartAddress */
    IQS(PVOID, ULONG, ULONG_PTR, ULONG, ICIF_QUERY | ICIF_SET),

    /* ThreadZeroTlsCell */
    IQS_SAME(ULONG, ULONG, ICIF_SET),

    /* ThreadPerformanceCount */
    IQS_SAME(LARGE_INTEGER, ULONG, ICIF_QUERY),

    /* ThreadAmILastThread */
    IQS_SAME(ULONG, ULONG, ICIF_QUERY),

    /* ThreadIdealProcessor */
    IQS_SAME(ULONG_PTR, ULONG, ICIF_SET),

    /* ThreadPriorityBoost */
    IQS(ULONG, ULONG, ULONG_PTR, ULONG, ICIF_QUERY | ICIF_SET),

    /* ThreadSetTlsArrayAddress */
    IQS_SAME(PVOID, ULONG, ICIF_SET | ICIF_SIZE_VARIABLE),

    /* ThreadIsIoPending */
    IQS_SAME(ULONG, ULONG, ICIF_QUERY),

    /* ThreadHideFromDebugger */
    IQS_SAME(CHAR, ULONG, ICIF_SET | ICIF_SET_SIZE_VARIABLE),

    /* ThreadBreakOnTermination */
    IQS_SAME(ULONG, ULONG, ICIF_QUERY | ICIF_SET),

    /* ThreadSwitchLegacyState */
    IQS_SAME(ULONG, ULONG, ICIF_SET),

    /* ThreadIsTerminated */
    IQS_SAME(ULONG, ULONG, ICIF_QUERY),

    /* ThreadLastSystemCall */
    IQS_NONE,

    /* ThreadIoPriority */
    IQS_NONE,

    /* ThreadCycleTime */
    IQS_NONE,

    /* ThreadPagePriority */
    IQS_NONE,

    /* ThreadActualBasePriority */
    IQS_NONE,

    /* ThreadTebInformation */
    IQS_NONE,

    /* ThreadCSwitchMon */
    IQS_NONE,

    /* ThreadCSwitchPmu */
    IQS_NONE,

    /* ThreadWow64Context */
    IQS_NONE,

    /* ThreadGroupInformation */
    IQS_NONE,

    /* ThreadUmsInformation */
    IQS_NONE,

    /* ThreadCounterProfiling */
    IQS_NONE,

    /* ThreadIdealProcessorEx */
    IQS_NONE,

    /* ThreadCpuAccountingInformation */
    IQS_NONE,
    // 6.2
    /* ThreadSuspendCount */
    IQS_NONE,
    // 6.3
    /* ThreadHeterogeneousCpuPolicy */
    IQS_NONE,
    // 10.0+
    /* ThreadContainerId */
    IQS_NONE,

    /* ThreadNameInformation */
    IQS_NONE,

    /* ThreadSelectedCpuSets */
    IQS_NONE,

    /* ThreadSystemThreadInformation */
    IQS_NONE,

    /* ThreadActualGroupAffinity */
    IQS_NONE,

    /* ThreadDynamicCodePolicyInfo */
    IQS_NONE,

    /* ThreadExplicitCaseSensitivity */
    IQS_NONE,

    /* ThreadWorkOnBehalfTicket */
    IQS_NONE,

    /* ThreadSubsystemInformation */
    IQS_NONE,

    /* ThreadDbgkWerReportActive */
    IQS_NONE,

    /* ThreadAttachContainer */
    IQS_NONE,

    /* ThreadManageWritesToExecutableMemory */
    IQS_NONE,

    /* ThreadPowerThrottlingState */
    IQS_NONE,

    /* ThreadWorkloadClass */
    IQS_NONE,

    /* ThreadCreateStateChange */
    IQS_NONE,

    /* ThreadApplyStateChange */
    IQS_NONE,

    /* ThreadStrongerBadHandleChecks */
    IQS_NONE,

    /* ThreadEffectiveIoPriority */
    IQS_NONE,

    /* ThreadEffectivePagePriority */
    IQS_NONE,
};

C_ASSERT(_ARRAYSIZE(PspThreadInfoClass) == MaxThreadInfoClass);

static inline NTSTATUS PspDefaultQueryInfoBufferCheck(ULONG Class,
						      const INFORMATION_CLASS_INFO *ClassList,
						      ULONG ClassListEntries,
						      PVOID Buffer,
						      ULONG BufferLength,
						      ULONG OPTIONAL *Length)
{
    if (Class >= ClassListEntries) {
	return STATUS_INVALID_INFO_CLASS;
    }

    if (!(ClassList[Class].Flags & ICIF_QUERY)) {
	return STATUS_INVALID_INFO_CLASS;
    }

    if ((ClassList[Class].RequiredSizeQuery > 0 &&
	 BufferLength != ClassList[Class].RequiredSizeQuery)
	&& (!(ClassList[Class].Flags & ICIF_QUERY_SIZE_VARIABLE))) {
	return STATUS_INFO_LENGTH_MISMATCH;
    }

    if (Length) {
	*Length = ClassList[Class].RequiredSizeQuery;
    }

    return STATUS_SUCCESS;
}

static inline NTSTATUS PspDefaultSetInfoBufferCheck(ULONG Class,
						    const INFORMATION_CLASS_INFO *ClassList,
						    ULONG ClassListEntries,
						    ULONG BufferLength)
{
    if (Class >= ClassListEntries) {
	return STATUS_INVALID_INFO_CLASS;
    }

    if (!(ClassList[Class].Flags & ICIF_SET)) {
	return STATUS_INVALID_INFO_CLASS;
    }

    if ((ClassList[Class].RequiredSizeSet > 0 &&
	 BufferLength != ClassList[Class].RequiredSizeSet)
	&& (!(ClassList[Class].Flags & ICIF_SET_SIZE_VARIABLE))) {
	return STATUS_INFO_LENGTH_MISMATCH;
    }

    return STATUS_SUCCESS;
}

NTSTATUS NtQueryInformationProcess(IN ASYNC_STATE State,
                                   IN HANDLE ProcessHandle,
                                   IN PROCESS_INFORMATION_CLASS ProcessInformationClass,
                                   IN PVOID Info,
                                   IN ULONG ProcessInformationLength,
                                   OUT OPTIONAL ULONG *ReturnLength)
{
    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    /* Verify Information Class validity */
    ULONG Length;
    RET_ERR(PspDefaultQueryInfoBufferCheck(ProcessInformationClass,
					   PspProcessInfoClass,
					   RTL_NUMBER_OF(PspProcessInfoClass),
					   Info,
					   ProcessInformationLength,
					   &Length));

    if (((ProcessInformationClass == ProcessCookie) ||
	 (ProcessInformationClass == ProcessImageInformation)) &&
	(ProcessHandle != NtCurrentProcess())) {
	/*
	 * Retrieving the process cookie is only allowed for the calling process
	 * itself! XP only allows NtCurrentProcess() as process handles even if
	 * a real handle actually represents the current process.
	 */
	return STATUS_INVALID_PARAMETER;
    }

    PPROCESS Process = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, ProcessHandle, PROCESS_QUERY_INFORMATION,
				      OBJECT_TYPE_PROCESS, (POBJECT *)&Process, NULL));
    assert(Process != NULL);
    ObDereferenceObject(Process);
    /* Check the information class */
    NTSTATUS Status = STATUS_SUCCESS;
    switch (ProcessInformationClass) {
    case ProcessBasicInformation:
    {
	/* Basic process information */
	PPROCESS_BASIC_INFORMATION ProcessBasicInfo = (PPROCESS_BASIC_INFORMATION)Info;
	ProcessBasicInfo->ExitStatus = Process->ExitStatus;
	ProcessBasicInfo->PebBaseAddress = (PVOID)Process->InitInfo.PebAddress;
	ProcessBasicInfo->AffinityMask = Process->AffinityMask;
	ProcessBasicInfo->UniqueProcessId = OBJECT_TO_GLOBAL_HANDLE(Process);
	ProcessBasicInfo->InheritedFromUniqueProcessId = Process->InheritedFromUniqueProcessId;
	ProcessBasicInfo->BasePriority = Process->BasePriority;
	break;
    }
#if 0
    case ProcessQuotaLimits:
	/* Process quota limits */
	PQUOTA_LIMITS QuotaLimits = (PQUOTA_LIMITS)ProcessInformation;
	/* Set max/min working set sizes */
	QuotaLimits->MaximumWorkingSetSize = Process->Vm.MaximumWorkingSetSize << PAGE_SHIFT;
	QuotaLimits->MinimumWorkingSetSize = Process->Vm.MinimumWorkingSetSize << PAGE_SHIFT;
	/* Set default time limits */
	QuotaLimits->TimeLimit.LowPart = MAXULONG;
	QuotaLimits->TimeLimit.HighPart = MAXULONG;
	/* Is quota block a default one? */
	if (Process->QuotaBlock == &PspDefaultQuotaBlock) {
	    /* Set default pools and pagefile limits */
	    QuotaLimits->PagedPoolLimit = (SIZE_T) -1;
	    QuotaLimits->NonPagedPoolLimit = (SIZE_T) -1;
	    QuotaLimits->PagefileLimit = (SIZE_T) -1;
	} else {
	    /* Get limits from non-default quota block */
	    QuotaLimits->PagedPoolLimit = Process->QuotaBlock->QuotaEntry[PagedPool].Limit;
	    QuotaLimits->NonPagedPoolLimit = Process->QuotaBlock->QuotaEntry[NonPagedPool].Limit;
	    QuotaLimits->PagefileLimit = Process->QuotaBlock->QuotaEntry[2].Limit;
	}
	break;

    case ProcessIoCounters:
	PROCESS_VALUES ProcessValues;
	/* Query IO counters from the process */
	KeQueryValuesProcess(&Process->Pcb, &ProcessValues);
	RtlCopyMemory(ProcessInformation, &ProcessValues.IoInfo,
		      sizeof(IO_COUNTERS));
	break;

    case ProcessTimes:
	/* Timing */
	PKERNEL_USER_TIMES ProcessTime = (PKERNEL_USER_TIMES)ProcessInformation;
	ULONG UserTime;
	ULONG KernelTime = KeQueryRuntimeProcess(&Process->Pcb, &UserTime);
	ProcessTime->CreateTime = Process->CreateTime;
	ProcessTime->UserTime.QuadPart = ((LONGLONG)UserTime) * KeMaximumIncrement;
	ProcessTime->KernelTime.QuadPart = ((LONGLONG)KernelTime) * KeMaximumIncrement;
	ProcessTime->ExitTime = Process->ExitTime;
	break;
#endif

    case ProcessDebugPort:
	/* Return whether or not we have a process debug port */
	*(PULONG_PTR)Info = (ULONG_PTR)(BOOLEAN)(Process->DebugPort != NULL);
	break;

#if 0
    case ProcessHandleCount:
	/* Count the number of handles this process has */
	ULONG HandleCount = ObGetProcessHandleCount(Process);
	*(PULONG) ProcessInformation = HandleCount;
	break;

    case ProcessSessionInformation:
	/* Session ID for the process */
	PPROCESS_SESSION_INFORMATION SessionInfo = (PPROCESS_SESSION_INFORMATION)ProcessInformation;
	/* Write back the Session ID */
	SessionInfo->SessionId = PsGetProcessSessionId(Process);
	break;

    case ProcessVmCounters:
	/* Virtual Memory Statistics */
	PVM_COUNTERS VmCounters = (PVM_COUNTERS)ProcessInformation;
	/* Return data from PROCESS */
	VmCounters->PeakVirtualSize = Process->PeakVirtualSize;
	VmCounters->VirtualSize = Process->VirtualSize;
	VmCounters->PageFaultCount = Process->Vm.PageFaultCount;
	VmCounters->PeakWorkingSetSize = Process->Vm.PeakWorkingSetSize;
	VmCounters->WorkingSetSize = Process->Vm.WorkingSetSize;
	VmCounters->QuotaPeakPagedPoolUsage = Process->QuotaPeak[PsPagedPool];
	VmCounters->QuotaPagedPoolUsage = Process->QuotaUsage[PsPagedPool];
	VmCounters->QuotaPeakNonPagedPoolUsage = Process->QuotaPeak[PsNonPagedPool];
	VmCounters->QuotaNonPagedPoolUsage = Process->QuotaUsage[PsNonPagedPool];
	VmCounters->PagefileUsage = Process->QuotaUsage[PsPageFile] << PAGE_SHIFT;
	VmCounters->PeakPagefileUsage = Process->QuotaPeak[PsPageFile] << PAGE_SHIFT;
	//VmCounters->PrivateUsage = Process->CommitCharge << PAGE_SHIFT;
	break;

    case ProcessDefaultHardErrorMode:
	/* Hard Error Processing Mode */
	*(PULONG) ProcessInformation = Process->DefaultHardErrorProcessing;
	break;

    case ProcessPriorityBoost:
	/* Priority Boosting status */
	*(PULONG) ProcessInformation = Process->Pcb.DisableBoost ? TRUE : FALSE;
	break;

    case ProcessDeviceMap:
	/* DOS Device Map */
	if (ProcessInformationLength == sizeof(PROCESS_DEVICEMAP_INFORMATION_EX)) {
	    PPROCESS_DEVICEMAP_INFORMATION_EX DeviceMapEx = ProcessInformation;
	    ULONG Flags = DeviceMapEx->Flags;
	    /* Only one flag is supported and it needs LUID mappings */
	    if ((Flags & ~PROCESS_LUID_DOSDEVICES_ONLY) != 0 || !ObIsLUIDDeviceMapsEnabled()) {
		Status = STATUS_INVALID_PARAMETER;
		break;
	    }
	} else {
	    /* This has to be the size of the Query union field for x64 compatibility! */
	    if (ProcessInformationLength != RTL_FIELD_SIZE(PROCESS_DEVICEMAP_INFORMATION, Query)) {
		Status = STATUS_INFO_LENGTH_MISMATCH;
		break;
	    }
	    /* No flags for standard call */
	    Flags = 0;
	}
	/* Set the return length */
	Length = ProcessInformationLength;
	/* Query the device map information */
	Status = ObQueryDeviceMapInformation(Process, ProcessInformation, Flags);
	break;

    case ProcessPriorityClass:
	/* Priority class */
	PPROCESS_PRIORITY_CLASS PsPriorityClass = (PPROCESS_PRIORITY_CLASS)ProcessInformation;
	/* Return current priority class */
	PsPriorityClass->PriorityClass = Process->PriorityClass;
	PsPriorityClass->Foreground = FALSE;
	break;

    case ProcessImageFileName:
	PUNICODE_STRING ImageName;
	/* Get the image path */
	Status = SeLocateProcessImageName(Process, &ImageName);
	if (NT_SUCCESS(Status)) {
	    /* Set return length */
	    Length = sizeof(OBJECT_NAME_INFORMATION) + ImageName->MaximumLength;

	    /* Make sure it's large enough */
	    if (Length <= ProcessInformationLength) {
		/* Copy it */
		RtlCopyMemory(ProcessInformation, ImageName, Length);
		/* Update pointer. TODO: This must be converted to client pointer */
		/* FIXME!!! */
		//((POBJECT_NAME_INFORMATION)ProcessInformation)->Buffer = 0;
	    } else {
		/* Buffer too small */
		Status = STATUS_INFO_LENGTH_MISMATCH;
	    }
	    /* Free the image path */
	    PspFreePool(ImageName);
	}
	break;

    case ProcessDebugFlags:
	/* Return the debug flag state */
	*(PULONG) ProcessInformation = Process->NoDebugInherit ? 0 : 1;
	break;

    case ProcessBreakOnTermination:
	/* Return the BreakOnTermination state */
	*(PULONG) ProcessInformation = Process->BreakOnTermination;
	break;
#endif

    case ProcessCookie:
	/* Per-process security cookie */
	*(PULONG) Info = Process->Cookie;
	break;

    case ProcessLUIDDeviceMapsEnabled:
	/* LUID device maps are not enabled yet. */
	*(PULONG)Info = FALSE;
	break;

#if 0
    case ProcessImageInformation:
	MmGetImageInformation((PSECTION_IMAGE_INFORMATION)ProcessInformation);
	break;

    case ProcessDebugObjectHandle:
	/* Get the debug port */
	HANDLE DebugPort = 0;
	Status = DbgkOpenProcessDebugPort(Process, &DebugPort);
	/* Return debug port's handle */
	*(PHANDLE) ProcessInformation = DebugPort;
	break;

    case ProcessHandleTracing:
	DPRINT1("Handle tracing Not implemented: %lx\n",
		ProcessInformationClass);
	UNIMPLEMENTED_ROUTINE;
	Status = STATUS_NOT_IMPLEMENTED;
	break;

    case ProcessWx86Information:
	/* Return if the flag is set */
	*(PULONG) ProcessInformation = (ULONG) Process->VdmAllowed;
	break;

    case ProcessWow64Information:
	/* Get the WOW64 process structure */
	ULONG_PTR Wow64 = 0;
#ifdef _WIN64
	Wow64 = (ULONG_PTR) Process->Wow64Process;
#else
	Wow64 = 0;
#endif
	*(PULONG_PTR) ProcessInformation = Wow64;
	break;

    case ProcessExecuteFlags:
	/* Get the options */
	ULONG ExecuteOptions = 0
	Status = MmGetExecuteOptions(&ExecuteOptions);
	*(PULONG) ProcessInformation = ExecuteOptions;
	break;
#endif

    case ProcessLdtInformation:
	DPRINT1("VDM/16-bit not implemented: %x\n",
		ProcessInformationClass);
	UNIMPLEMENTED_ROUTINE;
	Status = STATUS_NOT_IMPLEMENTED;
	break;

    case ProcessWorkingSetWatch:
	DPRINT1("WS Watch Not implemented: %x\n",
		ProcessInformationClass);
	UNIMPLEMENTED_ROUTINE;
	Status = STATUS_NOT_IMPLEMENTED;
	break;

    case ProcessPooledUsageAndLimits:
	DPRINT1("Pool limits Not implemented: %x\n",
		ProcessInformationClass);
	UNIMPLEMENTED_ROUTINE;
	Status = STATUS_NOT_IMPLEMENTED;
	break;

    default:
	UNIMPLEMENTED_ROUTINE;
	Status = STATUS_NOT_IMPLEMENTED;
    }

    if (ReturnLength && Length) {
	*ReturnLength = Length;
    }
    return Status;
}

NTSTATUS NtQueryInformationThread(IN ASYNC_STATE State,
                                  IN HANDLE ThreadHandle,
                                  IN THREAD_INFORMATION_CLASS ThreadInformationClass,
                                  IN PVOID Info,
                                  IN ULONG ThreadInformationLength,
                                  OUT OPTIONAL ULONG *ReturnLength)
{
    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    /* Verify Information Class validity */
    ULONG Length;
    RET_ERR(PspDefaultQueryInfoBufferCheck(ThreadInformationClass,
					   PspThreadInfoClass,
					   RTL_NUMBER_OF(PspThreadInfoClass),
					   Info,
					   ThreadInformationLength,
					   &Length));


    PTHREAD QueryThread = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, ThreadHandle, THREAD_QUERY_INFORMATION,
				      OBJECT_TYPE_THREAD, (POBJECT *)&QueryThread, NULL));
    assert(QueryThread != NULL);
    /* Check the information class */
    NTSTATUS Status = STATUS_SUCCESS;
    switch (ThreadInformationClass) {
    case ThreadTimes:
	RtlZeroMemory(Info, Length);
	((PKERNEL_USER_TIMES)Info)->CreateTime = QueryThread->CreateTime;
	break;

    case ThreadIsTerminated:
	*(PULONG)Info = QueryThread->Terminated;
	break;

    default:
	UNIMPLEMENTED_ROUTINE;
	Status = STATUS_NOT_IMPLEMENTED;
    }
    ObDereferenceObject(QueryThread);

    if (ReturnLength && Length) {
	*ReturnLength = Length;
    }
    return Status;
}

static NTSTATUS PspSetProcessPort(IN PTHREAD Thread,
				  IN PLPC_PORT_OBJECT *Port,
				  IN HANDLE PortHandle)
{
    PLPC_PORT_OBJECT NewPort = NULL;
    if (PortHandle) {
	RET_ERR(ObReferenceObjectByHandle(Thread, PortHandle, PORT_CONNECT,
					  OBJECT_TYPE_LPC_PORT,
					  (POBJECT *)&NewPort, NULL));
    }

    PLPC_PORT_OBJECT OldPort = *Port;
    *Port = NewPort;
    if (OldPort) {
	ObDereferenceObject(OldPort);
    }
    return STATUS_SUCCESS;
}

NTSTATUS NtSetInformationProcess(IN ASYNC_STATE State,
                                 IN HANDLE ProcessHandle,
                                 IN PROCESS_INFORMATION_CLASS ProcessInformationClass,
                                 IN PVOID Buffer,
                                 IN ULONG ProcessInformationLength)
{
    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    /* Verify Information Class validity */
    RET_ERR(PspDefaultSetInfoBufferCheck(ProcessInformationClass,
					 PspProcessInfoClass,
					 RTL_NUMBER_OF(PspProcessInfoClass),
					 ProcessInformationLength));

    PPROCESS Process = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, ProcessHandle, PROCESS_SET_INFORMATION,
				      OBJECT_TYPE_PROCESS, (POBJECT *)&Process, NULL));
    assert(Process != NULL);
    /* Check the information class */
    NTSTATUS Status = STATUS_SUCCESS;
    switch (ProcessInformationClass) {
    case ProcessExceptionPort:
	/* Set the process exception port */
	Status = PspSetProcessPort(Thread, &Process->ExceptionPort,
				   ((PPROCESS_EXCEPTION_PORT)Buffer)->ExceptionPortHandle);
	break;

    case ProcessDebugPort:
	/* Set the process debug port */
	Status = PspSetProcessPort(Thread, &Process->DebugPort, *(PHANDLE)Buffer);
	break;

    default:
	UNIMPLEMENTED_ROUTINE;
	Status = STATUS_NOT_IMPLEMENTED;
    }
    ObDereferenceObject(Process);
    return Status;

}

NTSTATUS NtSetInformationThread(IN ASYNC_STATE State,
                                IN HANDLE ThreadHandle,
                                IN THREAD_INFORMATION_CLASS ThreadInformationClass,
                                IN PVOID Info,
                                IN ULONG ThreadInformationLength)
{
    PTHREAD Thread = State.AsyncContext->Thread;
    assert(Thread != NULL);
    /* Verify Information Class validity */
    RET_ERR(PspDefaultSetInfoBufferCheck(ThreadInformationClass,
					 PspThreadInfoClass,
					 RTL_NUMBER_OF(PspThreadInfoClass),
					 ThreadInformationLength));

    PTHREAD QueryThread = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, ThreadHandle, THREAD_SET_INFORMATION,
				      OBJECT_TYPE_THREAD, (POBJECT *)&QueryThread, NULL));
    assert(QueryThread != NULL);
    ObDereferenceObject(QueryThread);
    /* Check the information class */
    NTSTATUS Status = STATUS_SUCCESS;
    switch (ThreadInformationClass) {
    default:
	UNIMPLEMENTED_ROUTINE;
	Status = STATUS_NOT_IMPLEMENTED;
    }
    return Status;
}
