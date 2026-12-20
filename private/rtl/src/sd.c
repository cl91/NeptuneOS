/*
 * Security descriptor routines that do not depend on NTDLL facilities.
 * These are shared by the NT Executive and NTDLL.
 */

#include <nt.h>

static inline ULONG RtlpRoundUp(IN ULONG Value, IN ULONG Alignment)
{
    return (Value + Alignment - 1) & ~(Alignment - 1);
}

static PSID RtlpGetOwnerFromDescriptor(IN PSECURITY_DESCRIPTOR Descriptor)
{
    PISECURITY_DESCRIPTOR Sd = Descriptor;

    if (!(Sd->Control & SE_SELF_RELATIVE)) {
	return Sd->Owner;
    }
    PISECURITY_DESCRIPTOR_RELATIVE RelSd = Descriptor;
    if (RelSd->Owner == 0) {
	return NULL;
    }
    return (PSID)((ULONG_PTR)Descriptor + RelSd->Owner);
}

static PSID RtlpGetGroupFromDescriptor(IN PSECURITY_DESCRIPTOR Descriptor)
{
    PISECURITY_DESCRIPTOR Sd = Descriptor;

    if (!(Sd->Control & SE_SELF_RELATIVE)) {
	return Sd->Group;
    }
    PISECURITY_DESCRIPTOR_RELATIVE RelSd = Descriptor;
    if (RelSd->Group == 0) {
	return NULL;
    }
    return (PSID)((ULONG_PTR)Descriptor + RelSd->Group);
}

static PACL RtlpGetSaclFromDescriptor(IN PSECURITY_DESCRIPTOR Descriptor)
{
    PISECURITY_DESCRIPTOR Sd = Descriptor;

    if (!(Sd->Control & SE_SACL_PRESENT)) {
	return NULL;
    }
    if (!(Sd->Control & SE_SELF_RELATIVE)) {
	return Sd->Sacl;
    }
    PISECURITY_DESCRIPTOR_RELATIVE RelSd = Descriptor;
    if (RelSd->Sacl == 0) {
	return NULL;
    }
    return (PACL)((ULONG_PTR)Descriptor + RelSd->Sacl);
}

static PACL RtlpGetDaclFromDescriptor(IN PSECURITY_DESCRIPTOR Descriptor)
{
    PISECURITY_DESCRIPTOR Sd = Descriptor;

    if (!(Sd->Control & SE_DACL_PRESENT)) {
	return NULL;
    }
    if (!(Sd->Control & SE_SELF_RELATIVE)) {
	return Sd->Dacl;
    }
    PISECURITY_DESCRIPTOR_RELATIVE RelSd = Descriptor;
    if (RelSd->Dacl == 0) {
	return NULL;
    }
    return (PACL)((ULONG_PTR)Descriptor + RelSd->Dacl);
}

static BOOLEAN RtlpValidSidAt(IN PSID Sid, IN ULONG Available,
			      OUT OPTIONAL PULONG SidLength)
{
    PISID SidHeader = Sid;

    if (Available < FIELD_OFFSET(SID, SubAuthority)) {
	return FALSE;
    }
    if ((SidHeader->Revision & 0xF) != SID_REVISION ||
	SidHeader->SubAuthorityCount > SID_MAX_SUB_AUTHORITIES) {
	return FALSE;
    }
    ULONG Length = RtlLengthRequiredSid(SidHeader->SubAuthorityCount);
    if (Length > Available) {
	return FALSE;
    }
    if (SidLength != NULL) {
	*SidLength = Length;
    }
    return TRUE;
}

static BOOLEAN RtlpValidAclAt(IN PACL Acl, IN ULONG Available)
{
    if (Available < sizeof(ACL)) {
	return FALSE;
    }
    if (Acl->AclRevision < MIN_ACL_REVISION || Acl->AclRevision > MAX_ACL_REVISION ||
	Acl->AclSize < sizeof(ACL) || Acl->AclSize > Available ||
	(Acl->AclSize % sizeof(USHORT)) != 0) {
	return FALSE;
    }

    ULONG Offset = sizeof(ACL);
    for (ULONG i = 0; i < Acl->AceCount; i++) {
	if (Acl->AclSize - Offset < sizeof(ACE_HEADER)) {
	    return FALSE;
	}
	PACE_HEADER Ace = (PACE_HEADER)((PUCHAR)Acl + Offset);
	if (Ace->AceSize < sizeof(ACE_HEADER) || (Ace->AceSize % sizeof(USHORT)) != 0 ||
	    Ace->AceSize > Acl->AclSize - Offset) {
	    return FALSE;
	}

	if (Ace->AceType <= ACCESS_MAX_MS_V2_ACE_TYPE) {
	    ULONG SidOffset = FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart);
	    if ((Ace->AceSize % sizeof(ULONG)) != 0 ||
		Ace->AceSize < SidOffset + FIELD_OFFSET(SID, SubAuthority) ||
		!RtlpValidSidAt((PSID)((PUCHAR)Ace + SidOffset), Ace->AceSize - SidOffset,
				NULL)) {
		return FALSE;
	    }
	} else if (Ace->AceType >= ACCESS_MIN_MS_OBJECT_ACE_TYPE &&
		   Ace->AceType <= ACCESS_MAX_MS_OBJECT_ACE_TYPE) {
	    if (Acl->AclRevision < ACL_REVISION4 || (Ace->AceSize % sizeof(ULONG)) != 0 ||
		Ace->AceSize <
		    FIELD_OFFSET(ACCESS_ALLOWED_OBJECT_ACE, Flags) + sizeof(ULONG)) {
		return FALSE;
	    }
	    PACCESS_ALLOWED_OBJECT_ACE ObjectAce = (PVOID)Ace;
	    ULONG SidOffset = FIELD_OFFSET(ACCESS_ALLOWED_OBJECT_ACE, Flags) +
			      sizeof(ULONG);
	    if (ObjectAce->Flags & ACE_OBJECT_TYPE_PRESENT) {
		SidOffset += sizeof(GUID);
	    }
	    if (ObjectAce->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT) {
		SidOffset += sizeof(GUID);
	    }
	    if (Ace->AceSize < SidOffset + FIELD_OFFSET(SID, SubAuthority) ||
		!RtlpValidSidAt((PSID)((PUCHAR)Ace + SidOffset), Ace->AceSize - SidOffset,
				NULL)) {
		return FALSE;
	    }
	}

	Offset += Ace->AceSize;
    }
    return TRUE;
}

static BOOLEAN RtlpValidateSDOffsetAndSize(IN ULONG Offset, IN ULONG Length,
					   IN ULONG MinLength, OUT PULONG MaxLength)
{
    *MaxLength = 0;
    if (Offset < sizeof(SECURITY_DESCRIPTOR_RELATIVE) || Offset >= Length ||
	Length - Offset < MinLength || (Offset % sizeof(ULONG)) != 0) {
	return FALSE;
    }
    *MaxLength = Length - Offset;
    return TRUE;
}

NTAPI NTSTATUS RtlCreateSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
					   IN ULONG Revision)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;

    if (Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    RtlZeroMemory(Sd, sizeof(*Sd));
    Sd->Revision = SECURITY_DESCRIPTOR_REVISION;
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS RtlCreateSecurityDescriptorRelative(IN PISECURITY_DESCRIPTOR_RELATIVE Sd,
						   IN ULONG Revision)
{
    if (Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    RtlZeroMemory(Sd, sizeof(*Sd));
    Sd->Revision = SECURITY_DESCRIPTOR_REVISION;
    Sd->Control = SE_SELF_RELATIVE;
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS RtlGetDaclSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
					    OUT PBOOLEAN DaclPresent, OUT PACL *Dacl,
					    OUT PBOOLEAN DaclDefaulted)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;

    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    *DaclPresent = (Sd->Control & SE_DACL_PRESENT) != 0;
    if (*DaclPresent) {
	*Dacl = RtlpGetDaclFromDescriptor(Sd);
	*DaclDefaulted = (Sd->Control & SE_DACL_DEFAULTED) != 0;
    }
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS RtlGetSaclSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
					    OUT PBOOLEAN SaclPresent, OUT PACL *Sacl,
					    OUT PBOOLEAN SaclDefaulted)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;

    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    *SaclPresent = (Sd->Control & SE_SACL_PRESENT) != 0;
    if (*SaclPresent) {
	*Sacl = RtlpGetSaclFromDescriptor(Sd);
	*SaclDefaulted = (Sd->Control & SE_SACL_DEFAULTED) != 0;
    }
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS RtlGetOwnerSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
					     OUT PSID *Owner, OUT PBOOLEAN OwnerDefaulted)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;

    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    *Owner = RtlpGetOwnerFromDescriptor(Sd);
    *OwnerDefaulted = (Sd->Control & SE_OWNER_DEFAULTED) != 0;
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS RtlGetGroupSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
					     OUT PSID *Group, OUT PBOOLEAN GroupDefaulted)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;

    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    *Group = RtlpGetGroupFromDescriptor(Sd);
    *GroupDefaulted = (Sd->Control & SE_GROUP_DEFAULTED) != 0;
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS RtlSetDaclSecurityDescriptor(IN OUT PSECURITY_DESCRIPTOR SecurityDescriptor,
					    IN BOOLEAN DaclPresent, IN PACL Dacl,
					    IN BOOLEAN DaclDefaulted)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;

    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    if (Sd->Control & SE_SELF_RELATIVE) {
	return STATUS_INVALID_SECURITY_DESCR;
    }
    if (!DaclPresent) {
	Sd->Control &= ~SE_DACL_PRESENT;
	return STATUS_SUCCESS;
    }
    Sd->Dacl = Dacl;
    Sd->Control |= SE_DACL_PRESENT;
    Sd->Control &= ~SE_DACL_DEFAULTED;
    if (DaclDefaulted) {
	Sd->Control |= SE_DACL_DEFAULTED;
    }
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS RtlSetSaclSecurityDescriptor(IN OUT PSECURITY_DESCRIPTOR SecurityDescriptor,
					    IN BOOLEAN SaclPresent, IN PACL Sacl,
					    IN BOOLEAN SaclDefaulted)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;

    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    if (Sd->Control & SE_SELF_RELATIVE) {
	return STATUS_INVALID_SECURITY_DESCR;
    }
    if (!SaclPresent) {
	Sd->Control &= ~SE_SACL_PRESENT;
	return STATUS_SUCCESS;
    }
    Sd->Sacl = Sacl;
    Sd->Control |= SE_SACL_PRESENT;
    Sd->Control &= ~SE_SACL_DEFAULTED;
    if (SaclDefaulted) {
	Sd->Control |= SE_SACL_DEFAULTED;
    }
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS
RtlSetOwnerSecurityDescriptor(IN OUT PSECURITY_DESCRIPTOR SecurityDescriptor,
			      IN PSID Owner, IN BOOLEAN OwnerDefaulted)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;

    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    if (Sd->Control & SE_SELF_RELATIVE) {
	return STATUS_INVALID_SECURITY_DESCR;
    }
    Sd->Owner = Owner;
    Sd->Control &= ~SE_OWNER_DEFAULTED;
    if (OwnerDefaulted) {
	Sd->Control |= SE_OWNER_DEFAULTED;
    }
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS
RtlSetGroupSecurityDescriptor(IN OUT PSECURITY_DESCRIPTOR SecurityDescriptor,
			      IN PSID Group, IN BOOLEAN GroupDefaulted)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;

    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    if (Sd->Control & SE_SELF_RELATIVE) {
	return STATUS_INVALID_SECURITY_DESCR;
    }
    Sd->Group = Group;
    Sd->Control &= ~SE_GROUP_DEFAULTED;
    if (GroupDefaulted) {
	Sd->Control |= SE_GROUP_DEFAULTED;
    }
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS RtlGetControlSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
					       OUT PSECURITY_DESCRIPTOR_CONTROL Control,
					       OUT PULONG Revision)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;

    *Revision = Sd->Revision;
    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION) {
	return STATUS_UNKNOWN_REVISION;
    }
    *Control = Sd->Control;
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS
RtlSetControlSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
				IN SECURITY_DESCRIPTOR_CONTROL BitsOfInterest,
				IN SECURITY_DESCRIPTOR_CONTROL BitsToSet)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;
    SECURITY_DESCRIPTOR_CONTROL ValidBits = SE_DACL_UNTRUSTED | SE_SERVER_SECURITY |
					    SE_DACL_AUTO_INHERIT_REQ |
					    SE_SACL_AUTO_INHERIT_REQ |
					    SE_DACL_AUTO_INHERITED |
					    SE_SACL_AUTO_INHERITED | SE_DACL_PROTECTED |
					    SE_SACL_PROTECTED;

    if ((BitsOfInterest & ~ValidBits) || (BitsToSet & ~BitsOfInterest)) {
	return STATUS_INVALID_PARAMETER;
    }
    Sd->Control &= ~BitsOfInterest;
    Sd->Control |= BitsToSet & BitsOfInterest;
    return STATUS_SUCCESS;
}

NTAPI ULONG RtlLengthSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor)
{
    PISECURITY_DESCRIPTOR Sd = SecurityDescriptor;
    ULONG Length = (Sd->Control & SE_SELF_RELATIVE) ?
		       sizeof(SECURITY_DESCRIPTOR_RELATIVE) :
		       sizeof(SECURITY_DESCRIPTOR);
    PSID Owner = RtlpGetOwnerFromDescriptor(Sd);
    PSID Group = RtlpGetGroupFromDescriptor(Sd);
    PACL Dacl = RtlpGetDaclFromDescriptor(Sd);
    PACL Sacl = RtlpGetSaclFromDescriptor(Sd);

    if (Owner != NULL) {
	Length += RtlpRoundUp(RtlLengthSid(Owner), sizeof(ULONG));
    }
    if (Group != NULL) {
	Length += RtlpRoundUp(RtlLengthSid(Group), sizeof(ULONG));
    }
    if (Dacl != NULL) {
	Length += RtlpRoundUp(Dacl->AclSize, sizeof(ULONG));
    }
    if (Sacl != NULL) {
	Length += RtlpRoundUp(Sacl->AclSize, sizeof(ULONG));
    }
    return Length;
}

NTAPI BOOLEAN RtlValidRelativeSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
						 IN ULONG SecurityDescriptorLength,
						 IN SECURITY_INFORMATION RequiredInformation)
{
    if (SecurityDescriptor == NULL ||
	SecurityDescriptorLength < sizeof(SECURITY_DESCRIPTOR_RELATIVE)) {
	return FALSE;
    }

    PISECURITY_DESCRIPTOR_RELATIVE Sd = SecurityDescriptor;
    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION ||
	!(Sd->Control & SE_SELF_RELATIVE)) {
	return FALSE;
    }

    ULONG Available = 0;
    if (Sd->Owner != 0) {
	if (!RtlpValidateSDOffsetAndSize(Sd->Owner, SecurityDescriptorLength,
					 FIELD_OFFSET(SID, SubAuthority), &Available) ||
	    !RtlpValidSidAt((PSID)((PUCHAR)Sd + Sd->Owner), Available, NULL)) {
	    return FALSE;
	}
    } else if (RequiredInformation & OWNER_SECURITY_INFORMATION) {
	return FALSE;
    }

    if (Sd->Group != 0) {
	if (!RtlpValidateSDOffsetAndSize(Sd->Group, SecurityDescriptorLength,
					 FIELD_OFFSET(SID, SubAuthority), &Available) ||
	    !RtlpValidSidAt((PSID)((PUCHAR)Sd + Sd->Group), Available, NULL)) {
	    return FALSE;
	}
    } else if (RequiredInformation & GROUP_SECURITY_INFORMATION) {
	return FALSE;
    }

    if ((Sd->Control & SE_DACL_PRESENT) && Sd->Dacl != 0) {
	if (!RtlpValidateSDOffsetAndSize(Sd->Dacl, SecurityDescriptorLength, sizeof(ACL),
					 &Available) ||
	    !RtlpValidAclAt((PACL)((PUCHAR)Sd + Sd->Dacl), Available)) {
	    return FALSE;
	}
    }
    if ((Sd->Control & SE_SACL_PRESENT) && Sd->Sacl != 0) {
	if (!RtlpValidateSDOffsetAndSize(Sd->Sacl, SecurityDescriptorLength, sizeof(ACL),
					 &Available) ||
	    !RtlpValidAclAt((PACL)((PUCHAR)Sd + Sd->Sacl), Available)) {
	    return FALSE;
	}
    }
    return TRUE;
}
