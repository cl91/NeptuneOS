#pragma once

#include <ntmmapi.h>
#include <ntpsapi.h>
#include <ntimage.h>
#include <rtlbasedef.h>

/*
 * Time Structure for RTL Time calls
 */
typedef struct _TIME_FIELDS {
    CSHORT Year;
    CSHORT Month;
    CSHORT Day;
    CSHORT Hour;
    CSHORT Minute;
    CSHORT Second;
    CSHORT Milliseconds;
    CSHORT Weekday;
} TIME_FIELDS, *PTIME_FIELDS;

typedef struct _RTL_BITMAP {
    ULONG SizeOfBitMap;		/* Number of bits in the bitmap */
    PULONG Buffer; /* Bitmap data, assumed sized to a DWORD boundary */
} RTL_BITMAP, *PRTL_BITMAP;

typedef const RTL_BITMAP *PCRTL_BITMAP;

typedef struct _RTL_USER_PROCESS_INFORMATION {
    ULONG Size;
    HANDLE ProcessHandle;
    HANDLE ThreadHandle;
    CLIENT_ID ClientId;
    SECTION_IMAGE_INFORMATION ImageInformation;
} RTL_USER_PROCESS_INFORMATION, *PRTL_USER_PROCESS_INFORMATION;

/*
 * Information Structures for RTL Debug Functions
 */
typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    ULONG Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    CHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, *PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULE_INFORMATION_EX {
    ULONG NextOffset;
    RTL_PROCESS_MODULE_INFORMATION BaseInfo;
    ULONG ImageCheckSum;
    ULONG TimeDateStamp;
    PVOID DefaultBase;
} RTL_PROCESS_MODULE_INFORMATION_EX, *PRTL_PROCESS_MODULE_INFORMATION_EX;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, *PRTL_PROCESS_MODULES;

/*
 * Thread Entrypoint
 */
typedef ULONG (NTAPI *PTHREAD_START_ROUTINE)(PVOID Parameter);

/* Exception record flags */
#define EXCEPTION_NONCONTINUABLE  0x01
#define EXCEPTION_UNWINDING       0x02
#define EXCEPTION_EXIT_UNWIND     0x04
#define EXCEPTION_STACK_INVALID   0x08
#define EXCEPTION_NESTED_CALL     0x10
#define EXCEPTION_TARGET_UNWIND   0x20
#define EXCEPTION_COLLIDED_UNWIND 0x40
#define EXCEPTION_UNWIND (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND | \
                          EXCEPTION_TARGET_UNWIND | EXCEPTION_COLLIDED_UNWIND)

#define IS_UNWINDING(Flag) ((Flag & EXCEPTION_UNWIND) != 0)
#define IS_DISPATCHING(Flag) ((Flag & EXCEPTION_UNWIND) == 0)
#define IS_TARGET_UNWIND(Flag) (Flag & EXCEPTION_TARGET_UNWIND)

/* Pseudo handle values for current process and thread */
static inline HANDLE NtCurrentProcess(VOID)
{
    return (HANDLE)((LONG_PTR)(-1));
}

static inline HANDLE NtCurrentThread(VOID)
{
    return ((HANDLE)(LONG_PTR)(-2));
}

/*
 * Unicode and UTF-8 Conversion Routines
 */
NTAPI NTSYSAPI NTSTATUS RtlUnicodeToUTF8N(CHAR *Utf8Dest, ULONG Utf8BytesMax,
					  ULONG *Utf8BytesWritten,
					  const WCHAR *UniSrc, ULONG UniBytes);

NTAPI NTSYSAPI NTSTATUS RtlUTF8ToUnicodeN(WCHAR *UniDest, ULONG UniBytesMax,
					  ULONG *UniBytesWritten,
					  const CHAR *Utf8Src,
					  ULONG Utf8Bytes);

NTAPI NTSYSAPI CCHAR RtlFindMostSignificantBit(IN ULONGLONG Set);

NTAPI NTSYSAPI CCHAR RtlFindLeastSignificantBit(IN ULONGLONG Set);

/*
 * RtlUshortByteSwap
 *
 * Swap the bytes of an unsigned short value.
 *
 * NOTES
 * Based on the inline versions in Wine winternl.h
 *
 * @implemented
 */
FORCEINLINE USHORT RtlUshortByteSwap(IN USHORT Source)
{
    return (Source >> 8) | (Source << 8);
}

/*
 * RtlUlongByteSwap
 *
 * Swap the bytes of an unsigned int value.
 *
 * NOTES
 * Based on the inline versions in Wine winternl.h
 *
 * @implemented
 */
FORCEINLINE ULONG RtlUlongByteSwap(IN ULONG Source)
{
    return ((ULONG)RtlUshortByteSwap((USHORT)Source) << 16) |
	RtlUshortByteSwap((USHORT)(Source >> 16));
}

/*
 * RtlUlonglongByteSwap
 *
 * Swap the bytes of an unsigned long long value.
 *
 * PARAMS
 *  i [I] Value to swap bytes of
 *
 * RETURNS
 *  The value with its bytes swapped.
 *
 * @implemented
 */
FORCEINLINE ULONGLONG RtlUlonglongByteSwap(IN ULONGLONG Source)
{
    return ((ULONGLONG)RtlUlongByteSwap(Source) << 32) | RtlUlongByteSwap(Source >> 32);
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlConvertLongToLargeInteger(LONG SignedInteger)
{
    LARGE_INTEGER RC;
    RC.QuadPart = SignedInteger;
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlConvertUlongToLargeInteger(ULONG UnsignedInteger)
{
    LARGE_INTEGER RC;
    RC.QuadPart = UnsignedInteger;
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlEnlargedIntegerMultiply(LONG Multiplicand,
						     LONG Multiplier)
{
    LARGE_INTEGER RC;
    RC.QuadPart = (LONGLONG)Multiplicand * Multiplier;
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE ULONG RtlEnlargedUnsignedDivide(ULARGE_INTEGER Dividend,
					    ULONG Divisor,
					    PULONG Remainder)
{
    if (Remainder)
	*Remainder = (ULONG)(Dividend.QuadPart % Divisor);
    return (ULONG)(Dividend.QuadPart / Divisor);
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlEnlargedUnsignedMultiply(ULONG Multiplicand,
						      ULONG Multiplier)
{
    LARGE_INTEGER RC;
    RC.QuadPart = (ULONGLONG)Multiplicand * Multiplier;
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlExtendedIntegerMultiply(LARGE_INTEGER Multiplicand,
						     LONG Multiplier)
{
    LARGE_INTEGER RC;
    RC.QuadPart = Multiplicand.QuadPart * Multiplier;
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlExtendedLargeIntegerDivide(LARGE_INTEGER Dividend,
							ULONG Divisor,
							PULONG Remainder)
{
    LARGE_INTEGER RC;
    if (Remainder)
	*Remainder = (ULONG)(Dividend.QuadPart % Divisor);
    RC.QuadPart = Dividend.QuadPart / Divisor;
    return RC;
}

/******************************************************************************
 * RtlExtendedMagicDivide
 *
 * Allows replacing a division by a longlong constant with a multiplication by
 * the inverse constant.
 *
 * RETURNS
 *  (Dividend * MagicDivisor) >> (64 + ShiftCount)
 *
 * NOTES
 *  If the divisor of a division is constant, the constants MagicDivisor and
 *  shift must be chosen such that
 *  MagicDivisor = 2^(64 + ShiftCount) / Divisor.
 *
 *  Then we have RtlExtendedMagicDivide(Dividend,MagicDivisor,ShiftCount) ==
 *  Dividend * MagicDivisor / 2^(64 + ShiftCount) == Dividend / Divisor.
 *
 *  The Parameter MagicDivisor although defined as LONGLONG is used as
 *  ULONGLONG.
 */

#define LOWER_32(A) ((A) & 0xffffffff)
#define UPPER_32(A) ((A) >> 32)

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER NTAPI RtlExtendedMagicDivide(LARGE_INTEGER Dividend,
						       LARGE_INTEGER MagicDivisor,
						       CCHAR ShiftCount)
{
    ULONGLONG DividendHigh;
    ULONGLONG DividendLow;
    ULONGLONG InverseDivisorHigh;
    ULONGLONG InverseDivisorLow;
    ULONGLONG AhBl;
    ULONGLONG AlBh;
    LARGE_INTEGER Result;
    BOOLEAN Positive;

    if (Dividend.QuadPart < 0) {
	DividendHigh = UPPER_32((ULONGLONG)-Dividend.QuadPart);
	DividendLow = LOWER_32((ULONGLONG)-Dividend.QuadPart);
	Positive = FALSE;
    } else {
	DividendHigh = UPPER_32((ULONGLONG)Dividend.QuadPart);
	DividendLow = LOWER_32((ULONGLONG)Dividend.QuadPart);
	Positive = TRUE;
    }
    InverseDivisorHigh = UPPER_32((ULONGLONG)MagicDivisor.QuadPart);
    InverseDivisorLow = LOWER_32((ULONGLONG)MagicDivisor.QuadPart);

    AhBl = DividendHigh * InverseDivisorLow;
    AlBh = DividendLow * InverseDivisorHigh;

    Result.QuadPart = (LONGLONG)((DividendHigh * InverseDivisorHigh + UPPER_32(AhBl) +
				  UPPER_32(AlBh) +
				  UPPER_32(LOWER_32(AhBl) + LOWER_32(AlBh) +
					   UPPER_32(DividendLow * InverseDivisorLow))) >>
				 ShiftCount);
    if (!Positive) {
	Result.QuadPart = -Result.QuadPart;
    }

    return Result;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlLargeIntegerAdd(LARGE_INTEGER Addend1,
					     LARGE_INTEGER Addend2)
{
    LARGE_INTEGER RC;
    RC.QuadPart = Addend1.QuadPart + Addend2.QuadPart;
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlLargeIntegerArithmeticShift(LARGE_INTEGER LargeInteger,
							 CCHAR ShiftCount)
{
    LARGE_INTEGER RC;
    CHAR Shift;
    Shift = ShiftCount % 64;
    if (Shift < 32) {
	RC.QuadPart = LargeInteger.QuadPart >> Shift;
    } else {
	/* copy the sign bit */
	RC.HighPart = (LargeInteger.HighPart & 0x80000000);
	RC.LowPart = LargeInteger.HighPart >> Shift;
    }
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlLargeIntegerDivide(LARGE_INTEGER Dividend,
						LARGE_INTEGER Divisor,
						PLARGE_INTEGER Remainder)
{
    LARGE_INTEGER RC;
    if (Remainder)
	Remainder->QuadPart = Dividend.QuadPart % Divisor.QuadPart;
    RC.QuadPart = Dividend.QuadPart / Divisor.QuadPart;
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlLargeIntegerNegate(LARGE_INTEGER Subtrahend)
{
    LARGE_INTEGER RC;
    RC.QuadPart = -Subtrahend.QuadPart;
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlLargeIntegerShiftLeft(LARGE_INTEGER LargeInteger,
						   CCHAR ShiftCount)
{
    LARGE_INTEGER RC;
    CCHAR Shift;
    Shift = ShiftCount % 64;
    RC.QuadPart = LargeInteger.QuadPart << Shift;
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlLargeIntegerShiftRight(LARGE_INTEGER LargeInteger,
						    CCHAR ShiftCount)
{
    LARGE_INTEGER RC;
    CCHAR Shift;
    Shift = ShiftCount % 64;
    RC.QuadPart = LargeInteger.QuadPart >> Shift;
    return RC;
}

/*
 * @implemented
 */
FORCEINLINE LARGE_INTEGER RtlLargeIntegerSubtract(LARGE_INTEGER Minuend,
						  LARGE_INTEGER Subtrahend)
{
    LARGE_INTEGER RC;
    RC.QuadPart = Minuend.QuadPart - Subtrahend.QuadPart;
    return RC;
}

/*
 * Time Functions
 */
NTAPI NTSYSAPI BOOLEAN RtlCutoverTimeToSystemTime(IN PTIME_FIELDS CutoverTimeFields,
						  OUT PLARGE_INTEGER SystemTime,
						  IN PLARGE_INTEGER CurrentTime,
						  IN BOOLEAN ThisYearsCutoverOnly);

NTAPI NTSYSAPI VOID RtlTimeToElapsedTimeFields(IN PLARGE_INTEGER Time,
					       OUT PTIME_FIELDS TimeFields);

NTAPI NTSYSAPI BOOLEAN RtlTimeFieldsToTime(IN PTIME_FIELDS TimeFields,
					   OUT PLARGE_INTEGER Time);

NTAPI NTSYSAPI VOID RtlTimeToTimeFields(IN PLARGE_INTEGER Time,
					OUT PTIME_FIELDS TimeFields);

NTAPI NTSYSAPI VOID RtlSecondsSince1970ToTime(IN ULONG SecondsSince1970,
					      OUT PLARGE_INTEGER Time);

NTAPI NTSYSAPI BOOLEAN RtlTimeToSecondsSince1970(IN PLARGE_INTEGER Time,
						 OUT PULONG ElapsedSeconds);

NTAPI NTSYSAPI BOOLEAN RtlTimeToSecondsSince1980(IN PLARGE_INTEGER Time,
						 OUT PULONG ElapsedSeconds);

NTAPI NTSYSAPI VOID RtlSecondsSince1980ToTime(IN ULONG ElapsedSeconds,
					      OUT PLARGE_INTEGER Time);

NTAPI NTSYSAPI ULONG RtlComputeCrc32(IN ULONG InitialCrc,
				     IN const UCHAR *Data,
				     IN ULONG Length);

NTAPI NTSYSAPI ULONG RtlRandom(IN OUT PULONG Seed);

NTAPI NTSYSAPI ULONG RtlRandomEx(IN OUT PULONG Seed);

NTAPI NTSYSAPI ULONG RtlUniform(IN OUT PULONG Seed);

/*
 * Range and Range List Flags
 */
#define RTL_RANGE_LIST_ADD_IF_CONFLICT                      0x00000001
#define RTL_RANGE_LIST_ADD_SHARED                           0x00000002

#define RTL_RANGE_SHARED                                    0x01
#define RTL_RANGE_CONFLICT                                  0x02

/*
 * RTL Range List Structures
 */
typedef struct _RTL_RANGE_LIST {
    LIST_ENTRY ListHead;
    ULONG Flags;
    ULONG Count;
    ULONG Stamp;
} RTL_RANGE_LIST, *PRTL_RANGE_LIST;

typedef struct _RTL_RANGE {
    ULONGLONG Start;
    ULONGLONG End;
    PVOID UserData;
    PVOID Owner;
    UCHAR Attributes;
    UCHAR Flags;
} RTL_RANGE, *PRTL_RANGE;

typedef struct _RANGE_LIST_ITERATOR {
    PLIST_ENTRY RangeListHead;
    PLIST_ENTRY MergedHead;
    PVOID Current;
    ULONG Stamp;
} RTL_RANGE_LIST_ITERATOR, *PRTL_RANGE_LIST_ITERATOR;

typedef struct _RTLP_RANGE_LIST_ENTRY {
    ULONGLONG Start;
    ULONGLONG End;
    union {
        struct {
            PVOID UserData;
            PVOID Owner;
        } Allocated;
        struct {
            LIST_ENTRY ListHead;
        } Merged;
    };
    UCHAR Attributes;
    UCHAR PublicFlags;
    USHORT PrivateFlags;
    LIST_ENTRY ListEntry;
} RTLP_RANGE_LIST_ENTRY, *PRTLP_RANGE_LIST_ENTRY;

C_ASSERT(RTL_SIZEOF_THROUGH_FIELD(RTL_RANGE, Flags) ==
	 RTL_SIZEOF_THROUGH_FIELD(RTLP_RANGE_LIST_ENTRY, PublicFlags));

/*
 * RTL Range List callbacks
 */
typedef BOOLEAN (NTAPI *PRTL_CONFLICT_RANGE_CALLBACK)(PVOID Context,
						      PRTL_RANGE Range);

/*
 * Range List functions
 */
NTAPI NTSYSAPI VOID RtlInitializeRangeList(OUT PRTL_RANGE_LIST RangeList);

NTAPI NTSYSAPI VOID RtlFreeRangeList(IN PRTL_RANGE_LIST RangeList);

NTAPI NTSYSAPI NTSTATUS RtlCopyRangeList(OUT PRTL_RANGE_LIST CopyRangeList,
					 IN PRTL_RANGE_LIST RangeList);

NTAPI NTSYSAPI NTSTATUS RtlMergeRangeLists(OUT PRTL_RANGE_LIST MergedRangeList,
					   IN PRTL_RANGE_LIST RangeList1,
					   IN PRTL_RANGE_LIST RangeList2,
					   IN ULONG Flags);

NTAPI NTSYSAPI NTSTATUS RtlInvertRangeList(OUT PRTL_RANGE_LIST InvertedRangeList,
					   IN PRTL_RANGE_LIST RangeList);

NTAPI NTSYSAPI NTSTATUS RtlAddRange(IN OUT PRTL_RANGE_LIST RangeList,
				    IN ULONGLONG Start,
				    IN ULONGLONG End,
				    IN UCHAR Attributes,
				    IN ULONG Flags,
				    IN OPTIONAL PVOID UserData,
				    IN OPTIONAL PVOID Owner);

NTAPI NTSYSAPI NTSTATUS RtlDeleteRange(IN OUT PRTL_RANGE_LIST RangeList,
				       IN ULONGLONG Start,
				       IN ULONGLONG End,
				       IN PVOID Owner);

NTAPI NTSYSAPI NTSTATUS RtlDeleteOwnersRanges(IN OUT PRTL_RANGE_LIST RangeList,
					      IN PVOID Owner);

NTAPI NTSYSAPI NTSTATUS RtlFindRange(IN PRTL_RANGE_LIST RangeList,
				     IN ULONGLONG Minimum,
				     IN ULONGLONG Maximum,
				     IN ULONG Length,
				     IN ULONG Alignment,
				     IN ULONG Flags,
				     IN UCHAR AttributeAvailableMask,
				     IN OPTIONAL PVOID Context,
				     IN OPTIONAL PRTL_CONFLICT_RANGE_CALLBACK Callback,
				     OUT PULONGLONG Start);

NTAPI NTSYSAPI NTSTATUS RtlIsRangeAvailable(IN PRTL_RANGE_LIST RangeList,
					    IN ULONGLONG Start,
					    IN ULONGLONG End,
					    IN ULONG Flags,
					    IN UCHAR AttributeAvailableMask,
					    IN OPTIONAL PVOID Context,
					    IN OPTIONAL PRTL_CONFLICT_RANGE_CALLBACK Callback,
					    OUT PBOOLEAN Available);

NTAPI NTSYSAPI NTSTATUS RtlGetFirstRange(IN PRTL_RANGE_LIST RangeList,
					 OUT PRTL_RANGE_LIST_ITERATOR Iterator,
					 OUT PRTL_RANGE *Range);

NTAPI NTSYSAPI NTSTATUS RtlGetNextRange(IN OUT PRTL_RANGE_LIST_ITERATOR Iterator,
					OUT PRTL_RANGE *Range,
					IN BOOLEAN MoveForwards);

/*
 * Security identifier routines shared by NTOS and NTDLL
 */
NTAPI NTSYSAPI ULONG RtlLengthSid(IN PSID Sid);

NTAPI NTSYSAPI ULONG RtlLengthRequiredSid(IN ULONG SubAuthorityCount);

NTAPI NTSYSAPI NTSTATUS RtlInitializeSid(IN PSID Sid,
					 IN PSID_IDENTIFIER_AUTHORITY IdentifierAuthority,
					 IN UCHAR SubAuthorityCount);

NTAPI NTSYSAPI PULONG RtlSubAuthoritySid(IN PSID Sid,
					 IN ULONG SubAuthority);

NTAPI NTSYSAPI PUCHAR RtlSubAuthorityCountSid(IN PSID Sid);

NTAPI NTSYSAPI PSID_IDENTIFIER_AUTHORITY RtlIdentifierAuthoritySid(IN PSID Sid);

NTAPI NTSYSAPI BOOLEAN RtlEqualSid(IN PSID Sid1,
				   IN PSID Sid2);

NTAPI NTSYSAPI NTSTATUS RtlCopySid(IN ULONG BufferLength,
				   IN PSID Dest,
				   IN PSID Src);

NTAPI NTSYSAPI BOOLEAN RtlEqualPrefixSid(IN PSID Sid1,
					 IN PSID Sid2);

NTAPI NTSYSAPI NTSTATUS RtlCopySidAndAttributesArray(IN ULONG Count,
						     IN PSID_AND_ATTRIBUTES Src,
						     IN ULONG SidAreaSize,
						     IN PSID_AND_ATTRIBUTES Dest,
						     IN PSID SidArea,
						     OUT PSID *RemainingSidArea,
						     OUT PULONG RemainingSidAreaSize);

/*
 * Security descriptor routines shared by NTOS and NTDLL
 */
NTAPI NTSYSAPI NTSTATUS RtlCreateSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
						    IN ULONG Revision);

NTAPI NTSYSAPI NTSTATUS
RtlCreateSecurityDescriptorRelative(IN PISECURITY_DESCRIPTOR_RELATIVE SecurityDescriptor,
				    IN ULONG Revision);

NTAPI NTSYSAPI NTSTATUS RtlGetDaclSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
						     OUT PBOOLEAN DaclPresent,
						     OUT PACL *Dacl,
						     OUT PBOOLEAN DaclDefaulted);

NTAPI NTSYSAPI NTSTATUS RtlGetSaclSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
						     OUT PBOOLEAN SaclPresent,
						     OUT PACL *Sacl,
						     OUT PBOOLEAN SaclDefaulted);

NTAPI NTSYSAPI NTSTATUS
RtlGetOwnerSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
			      OUT PSID *Owner,
			      OUT PBOOLEAN OwnerDefaulted);

NTAPI NTSYSAPI NTSTATUS
RtlGetGroupSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
			      OUT PSID *Group,
			      OUT PBOOLEAN GroupDefaulted);

NTAPI NTSYSAPI NTSTATUS
RtlSetDaclSecurityDescriptor(IN OUT PSECURITY_DESCRIPTOR SecurityDescriptor,
			     IN BOOLEAN DaclPresent,
			     IN PACL Dacl,
			     IN BOOLEAN DaclDefaulted);

NTAPI NTSYSAPI NTSTATUS
RtlSetSaclSecurityDescriptor(IN OUT PSECURITY_DESCRIPTOR SecurityDescriptor,
			     IN BOOLEAN SaclPresent,
			     IN PACL Sacl,
			     IN BOOLEAN SaclDefaulted);

NTAPI NTSYSAPI NTSTATUS
RtlSetOwnerSecurityDescriptor(IN OUT PSECURITY_DESCRIPTOR SecurityDescriptor,
			      IN PSID Owner,
			      IN BOOLEAN OwnerDefaulted);

NTAPI NTSYSAPI NTSTATUS
RtlSetGroupSecurityDescriptor(IN OUT PSECURITY_DESCRIPTOR SecurityDescriptor,
			      IN PSID Group,
			      IN BOOLEAN GroupDefaulted);

NTAPI NTSYSAPI ULONG RtlLengthSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor);

NTAPI NTSYSAPI NTSTATUS
RtlGetControlSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
				OUT PSECURITY_DESCRIPTOR_CONTROL Control,
				OUT PULONG Revision);


NTAPI NTSYSAPI NTSTATUS
RtlSetControlSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
				IN SECURITY_DESCRIPTOR_CONTROL ControlBitsOfInterest,
				IN SECURITY_DESCRIPTOR_CONTROL ControlBitsToSet);

NTAPI NTSYSAPI BOOLEAN
RtlValidRelativeSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptorInput,
				   IN ULONG SecurityDescriptorLength,
				   IN SECURITY_INFORMATION RequiredInformation);

#ifndef _NTOSKRNL_

NTAPI NTSYSAPI NTSTATUS
RtlAbsoluteToSelfRelativeSD(IN PSECURITY_DESCRIPTOR AbsoluteSecurityDescriptor,
			    IN OUT PSECURITY_DESCRIPTOR SelfRelativeSecurityDescriptor,
			    IN PULONG BufferLength);

NTAPI NTSYSAPI NTSTATUS RtlMakeSelfRelativeSD(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
					      OUT PSECURITY_DESCRIPTOR SelfRelativeSD,
					      IN OUT PULONG BufferLength);

NTAPI NTSYSAPI NTSTATUS RtlSelfRelativeToAbsoluteSD(IN PSECURITY_DESCRIPTOR SelfRelativeSD,
						    OUT PSECURITY_DESCRIPTOR AbsoluteSD,
						    IN PULONG AbsoluteSDSize,
						    IN PACL Dacl,
						    IN PULONG DaclSize,
						    IN PACL Sacl,
						    IN PULONG SaclSize,
						    IN PSID Owner,
						    IN PULONG OwnerSize,
						    IN PSID PrimaryGroup,
						    IN PULONG PrimaryGroupSize);

NTAPI NTSYSAPI NTSTATUS RtlSelfRelativeToAbsoluteSD2(IN OUT PSECURITY_DESCRIPTOR SelfRelativeSD,
						     OUT PULONG BufferSize);

#ifdef _MSC_VER
#include <nturtl.h>
#endif	/* _MSC_VER */

#endif	/* !_NTOSKRNL_ */
