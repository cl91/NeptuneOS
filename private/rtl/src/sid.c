/*
 * Security identifier routines that do not depend on NTDLL facilities.
 * These are shared by the NT Executive and NTDLL.
 */

#include <nt.h>

NTAPI ULONG RtlLengthRequiredSid(IN ULONG SubAuthorityCount)
{
    return (ULONG)FIELD_OFFSET(SID, SubAuthority[SubAuthorityCount]);
}

NTAPI ULONG RtlLengthSid(IN PSID Sid_)
{
    PISID Sid = Sid_;

    return (ULONG)FIELD_OFFSET(SID, SubAuthority[Sid->SubAuthorityCount]);
}

NTAPI NTSTATUS RtlInitializeSid(IN PSID Sid_,
				IN PSID_IDENTIFIER_AUTHORITY IdentifierAuthority,
				IN UCHAR SubAuthorityCount)
{
    PISID Sid = Sid_;

    Sid->Revision = SID_REVISION;
    Sid->SubAuthorityCount = SubAuthorityCount;
    Sid->IdentifierAuthority = *IdentifierAuthority;
    return STATUS_SUCCESS;
}

NTAPI PULONG RtlSubAuthoritySid(IN PSID Sid_,
				IN ULONG SubAuthority)
{
    PISID Sid = Sid_;

    return &Sid->SubAuthority[SubAuthority];
}

NTAPI PUCHAR RtlSubAuthorityCountSid(IN PSID Sid_)
{
    PISID Sid = Sid_;

    return &Sid->SubAuthorityCount;
}

NTAPI PSID_IDENTIFIER_AUTHORITY RtlIdentifierAuthoritySid(IN PSID Sid_)
{
    PISID Sid = Sid_;

    return &Sid->IdentifierAuthority;
}

NTAPI BOOLEAN RtlEqualSid(IN PSID Sid1_,
			  IN PSID Sid2_)
{
    PISID Sid1 = Sid1_, Sid2 = Sid2_;

    if (*(PUSHORT)&Sid1->Revision != *(PUSHORT)&Sid2->Revision) {
	return FALSE;
    }
    return RtlEqualMemory(Sid1, Sid2, RtlLengthSid(Sid1));
}

NTAPI NTSTATUS RtlCopySid(IN ULONG BufferLength,
			  IN PSID Dest,
			  IN PSID Src)
{
    ULONG SidLength = RtlLengthSid(Src);

    if (SidLength > BufferLength) {
	return STATUS_BUFFER_TOO_SMALL;
    }
    RtlMoveMemory(Dest, Src, SidLength);
    return STATUS_SUCCESS;
}

NTAPI BOOLEAN RtlEqualPrefixSid(IN PSID Sid1_,
				IN PSID Sid2_)
{
    PISID Sid1 = Sid1_, Sid2 = Sid2_;

    if (Sid1->Revision != Sid2->Revision) {
	return FALSE;
    }
    if ((Sid1->IdentifierAuthority.Value[0] != Sid2->IdentifierAuthority.Value[0])
	|| (Sid1->IdentifierAuthority.Value[1] != Sid2->IdentifierAuthority.Value[1])
	|| (Sid1->IdentifierAuthority.Value[2] != Sid2->IdentifierAuthority.Value[2])
	|| (Sid1->IdentifierAuthority.Value[3] != Sid2->IdentifierAuthority.Value[3])
	|| (Sid1->IdentifierAuthority.Value[4] != Sid2->IdentifierAuthority.Value[4])
	|| (Sid1->IdentifierAuthority.Value[5] != Sid2->IdentifierAuthority.Value[5])) {
	return FALSE;
    }
    if (Sid1->SubAuthorityCount != Sid2->SubAuthorityCount) {
	return FALSE;
    }
    if (!Sid1->SubAuthorityCount) {
	return TRUE;
    }
    for (ULONG i = 0; (i + 1) < Sid1->SubAuthorityCount; i++) {
	if (Sid1->SubAuthority[i] != Sid2->SubAuthority[i]) {
	    return FALSE;
	}
    }
    return TRUE;
}

NTAPI NTSTATUS RtlCopySidAndAttributesArray(IN ULONG Count,
					    IN PSID_AND_ATTRIBUTES Src,
					    IN ULONG SidAreaSize,
					    IN PSID_AND_ATTRIBUTES Dest,
					    IN PSID SidArea,
					    OUT PSID *RemainingSidArea,
					    OUT PULONG RemainingSidAreaSize)
{
    for (ULONG i = 0; i < Count; i++) {
	ULONG SidLength = RtlLengthSid(Src[i].Sid);
	if (SidLength > SidAreaSize) {
	    return STATUS_BUFFER_TOO_SMALL;
	}
	SidAreaSize -= SidLength;
	Dest[i].Sid = SidArea;
	Dest[i].Attributes = Src[i].Attributes;
	RtlCopySid(SidLength, SidArea, Src[i].Sid);
	SidArea = (PSID)((ULONG_PTR)SidArea + SidLength);
    }

    *RemainingSidArea = SidArea;
    *RemainingSidAreaSize = SidAreaSize;
    return STATUS_SUCCESS;
}
