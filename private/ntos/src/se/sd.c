#include "sepriv.h"

#define SEP_SD_DACL_CONTROL_BITS				\
    (SE_DACL_DEFAULTED | SE_DACL_UNTRUSTED |			\
     SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED |	\
     SE_DACL_PROTECTED)

#define SEP_SD_SACL_CONTROL_BITS				\
    (SE_SACL_DEFAULTED |					\
     SE_SACL_AUTO_INHERIT_REQ | SE_SACL_AUTO_INHERITED |	\
     SE_SACL_PROTECTED)

#define SEP_SUPPORTED_SECURITY_INFORMATION		\
    (OWNER_SECURITY_INFORMATION |			\
     GROUP_SECURITY_INFORMATION |			\
     DACL_SECURITY_INFORMATION |			\
     SACL_SECURITY_INFORMATION |			\
     PROTECTED_DACL_SECURITY_INFORMATION |		\
     UNPROTECTED_DACL_SECURITY_INFORMATION |		\
     PROTECTED_SACL_SECURITY_INFORMATION |		\
     UNPROTECTED_SACL_SECURITY_INFORMATION)

#define SEP_ALL_SECURITY_INFORMATION				\
    (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |	\
     DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION)

static inline ULONG SepRoundUp(IN ULONG Value,
			       IN ULONG Alignment)
{
    return (Value + Alignment - 1) & ~(Alignment - 1);
}

typedef struct _SEP_SD_PARTS {
    PSID Owner;
    ULONG OwnerLength;
    BOOLEAN OwnerDefaulted;
    PSID Group;
    ULONG GroupLength;
    BOOLEAN GroupDefaulted;
    BOOLEAN DaclPresent;
    PACL Dacl;
    ULONG DaclLength;
    SECURITY_DESCRIPTOR_CONTROL DaclControl;
    BOOLEAN SaclPresent;
    PACL Sacl;
    ULONG SaclLength;
    SECURITY_DESCRIPTOR_CONTROL SaclControl;
} SEP_SD_PARTS, *PSEP_SD_PARTS;

static BOOLEAN SepValidSecurityInformation(IN SECURITY_INFORMATION Information,
					   IN BOOLEAN MustBeNonZero)
{
    if ((MustBeNonZero && Information == 0) ||
	(Information & ~((SECURITY_INFORMATION)SEP_SUPPORTED_SECURITY_INFORMATION))) {
	return FALSE;
    }
    if ((Information & PROTECTED_DACL_SECURITY_INFORMATION) &&
	(Information & UNPROTECTED_DACL_SECURITY_INFORMATION)) {
	return FALSE;
    }
    if ((Information & PROTECTED_SACL_SECURITY_INFORMATION) &&
	(Information & UNPROTECTED_SACL_SECURITY_INFORMATION)) {
	return FALSE;
    }
    return TRUE;
}

static ACCESS_MASK SepQuerySecurityAccess(IN SECURITY_INFORMATION Information)
{
    ACCESS_MASK Access = 0;

    if (Information & (OWNER_SECURITY_INFORMATION |
		       GROUP_SECURITY_INFORMATION |
		       DACL_SECURITY_INFORMATION |
		       PROTECTED_DACL_SECURITY_INFORMATION |
		       UNPROTECTED_DACL_SECURITY_INFORMATION)) {
	Access |= READ_CONTROL;
    }
    if (Information & (SACL_SECURITY_INFORMATION |
		       PROTECTED_SACL_SECURITY_INFORMATION |
		       UNPROTECTED_SACL_SECURITY_INFORMATION)) {
	Access |= ACCESS_SYSTEM_SECURITY;
    }
    return Access;
}

static ACCESS_MASK SepSetSecurityAccess(IN SECURITY_INFORMATION Information)
{
    ACCESS_MASK Access = 0;

    if (Information & (OWNER_SECURITY_INFORMATION |
		       GROUP_SECURITY_INFORMATION)) {
	Access |= WRITE_OWNER;
    }
    if (Information & (DACL_SECURITY_INFORMATION |
		       PROTECTED_DACL_SECURITY_INFORMATION |
		       UNPROTECTED_DACL_SECURITY_INFORMATION)) {
	Access |= WRITE_DAC;
    }
    if (Information & (SACL_SECURITY_INFORMATION |
		       PROTECTED_SACL_SECURITY_INFORMATION |
		       UNPROTECTED_SACL_SECURITY_INFORMATION)) {
	Access |= ACCESS_SYSTEM_SECURITY;
    }
    return Access;
}

static NTSTATUS SepParseSecurityDescriptor(IN PSECURITY_DESCRIPTOR Descriptor,
					   OUT PSEP_SD_PARTS Parts)
{
    SECURITY_DESCRIPTOR_CONTROL Control;
    ULONG Revision;

    RtlZeroMemory(Parts, sizeof(*Parts));
    RET_ERR(RtlGetControlSecurityDescriptor(Descriptor, &Control, &Revision));
    RET_ERR(RtlGetOwnerSecurityDescriptor(Descriptor, &Parts->Owner,
					  &Parts->OwnerDefaulted));
    if (Parts->Owner != NULL) {
	Parts->OwnerLength = RtlLengthSid(Parts->Owner);
    }
    RET_ERR(RtlGetGroupSecurityDescriptor(Descriptor, &Parts->Group,
					  &Parts->GroupDefaulted));
    if (Parts->Group != NULL) {
	Parts->GroupLength = RtlLengthSid(Parts->Group);
    }

    BOOLEAN Defaulted = FALSE;
    PACL Acl = NULL;
    RET_ERR(RtlGetDaclSecurityDescriptor(Descriptor, &Parts->DaclPresent,
					 &Acl, &Defaulted));
    if (Parts->DaclPresent) {
	Parts->Dacl = Acl;
	Parts->DaclLength = Acl != NULL ? Acl->AclSize : 0;
	Parts->DaclControl = Control & SEP_SD_DACL_CONTROL_BITS;
    }

    Acl = NULL;
    Defaulted = FALSE;
    RET_ERR(RtlGetSaclSecurityDescriptor(Descriptor, &Parts->SaclPresent,
					 &Acl, &Defaulted));
    if (Parts->SaclPresent) {
	Parts->Sacl = Acl;
	Parts->SaclLength = Acl != NULL ? Acl->AclSize : 0;
	Parts->SaclControl = Control & SEP_SD_SACL_CONTROL_BITS;
    }
    return STATUS_SUCCESS;
}

static ULONG SepSecurityDescriptorRequiredLength(IN PSEP_SD_PARTS Parts,
						 IN SECURITY_INFORMATION Information)
{
    ULONG Length = sizeof(SECURITY_DESCRIPTOR_RELATIVE);

    if ((Information & OWNER_SECURITY_INFORMATION) && Parts->Owner != NULL) {
	Length += SepRoundUp(Parts->OwnerLength, sizeof(ULONG));
    }
    if ((Information & GROUP_SECURITY_INFORMATION) && Parts->Group != NULL) {
	Length += SepRoundUp(Parts->GroupLength, sizeof(ULONG));
    }
    if ((Information & DACL_SECURITY_INFORMATION) && Parts->DaclPresent &&
	Parts->Dacl != NULL) {
	Length += SepRoundUp(Parts->DaclLength, sizeof(ULONG));
    }
    if ((Information & SACL_SECURITY_INFORMATION) && Parts->SaclPresent &&
	Parts->Sacl != NULL) {
	Length += SepRoundUp(Parts->SaclLength, sizeof(ULONG));
    }
    return Length;
}

static VOID SepWriteSecurityDescriptor(IN PSEP_SD_PARTS Parts,
				       IN SECURITY_INFORMATION Information,
				       IN OUT PSECURITY_DESCRIPTOR Buffer,
				       IN ULONG Length)
{
    PISECURITY_DESCRIPTOR_RELATIVE Sd = Buffer;
    ULONG_PTR Current = (ULONG_PTR)(Sd + 1);

    RtlZeroMemory(Buffer, Length);
    RtlCreateSecurityDescriptorRelative(Sd, SECURITY_DESCRIPTOR_REVISION);

    if ((Information & OWNER_SECURITY_INFORMATION) && Parts->Owner != NULL) {
	Sd->Owner = (ULONG)(Current - (ULONG_PTR)Sd);
	RtlCopyMemory((PVOID)Current, Parts->Owner, Parts->OwnerLength);
	if (Parts->OwnerDefaulted) {
	    Sd->Control |= SE_OWNER_DEFAULTED;
	}
	Current += SepRoundUp(Parts->OwnerLength, sizeof(ULONG));
    }

    if ((Information & GROUP_SECURITY_INFORMATION) && Parts->Group != NULL) {
	Sd->Group = (ULONG)(Current - (ULONG_PTR)Sd);
	RtlCopyMemory((PVOID)Current, Parts->Group, Parts->GroupLength);
	if (Parts->GroupDefaulted) {
	    Sd->Control |= SE_GROUP_DEFAULTED;
	}
	Current += SepRoundUp(Parts->GroupLength, sizeof(ULONG));
    }

    if ((Information & DACL_SECURITY_INFORMATION) && Parts->DaclPresent) {
	Sd->Control |= SE_DACL_PRESENT | (Parts->DaclControl & SEP_SD_DACL_CONTROL_BITS);
	if (Parts->Dacl != NULL) {
	    Sd->Dacl = (ULONG)(Current - (ULONG_PTR)Sd);
	    RtlCopyMemory((PVOID)Current, Parts->Dacl, Parts->DaclLength);
	    Current += SepRoundUp(Parts->DaclLength, sizeof(ULONG));
	}
    }

    if ((Information & SACL_SECURITY_INFORMATION) && Parts->SaclPresent) {
	Sd->Control |= SE_SACL_PRESENT | (Parts->SaclControl & SEP_SD_SACL_CONTROL_BITS);
	if (Parts->Sacl != NULL) {
	    Sd->Sacl = (ULONG)(Current - (ULONG_PTR)Sd);
	    RtlCopyMemory((PVOID)Current, Parts->Sacl, Parts->SaclLength);
	    Current += SepRoundUp(Parts->SaclLength, sizeof(ULONG));
	}
    }
}

static BOOLEAN SepValidSidStructure(IN PSID Sid)
{
    PISID SidHeader = Sid;

    return Sid != NULL &&
	((SidHeader->Revision & 0xF) == SID_REVISION) &&
	(SidHeader->SubAuthorityCount <= SID_MAX_SUB_AUTHORITIES);
}

NTSTATUS NtQuerySecurityObject(IN ASYNC_STATE AsyncState,
                               IN HANDLE ObjectHandle,
                               IN SECURITY_INFORMATION SecurityInformationClass,
                               OUT PVOID DescriptorBuffer,
                               IN ULONG DescriptorBufferLength,
                               OUT ULONG *RequiredLength)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    if (!SepValidSecurityInformation(SecurityInformationClass, FALSE)) {
	return STATUS_INVALID_PARAMETER;
    }

    POBJECT Object = NULL;
    RET_ERR(ObReferenceObjectByHandle(
	Thread, ObjectHandle, SepQuerySecurityAccess(SecurityInformationClass),
	OBJECT_TYPE_ANY, &Object, NULL));

    POBJECT_HEADER Header = OBJECT_TO_OBJECT_HEADER(Object);
    SEP_SD_PARTS Parts = {};
    NTSTATUS Status = STATUS_SUCCESS;
    if (Header->SecurityDescriptor != NULL) {
	Status = SepParseSecurityDescriptor(Header->SecurityDescriptor, &Parts);
	if (!NT_SUCCESS(Status)) {
	    goto out;
	}
    }

    ULONG Length = SepSecurityDescriptorRequiredLength(&Parts, SecurityInformationClass);
    if (RequiredLength != NULL) {
	*RequiredLength = Length;
    }
    if (DescriptorBuffer == NULL || DescriptorBufferLength < Length) {
	Status = STATUS_BUFFER_TOO_SMALL;
	goto out;
    }

    SepWriteSecurityDescriptor(&Parts, SecurityInformationClass,
			       DescriptorBuffer, Length);
    Status = STATUS_SUCCESS;

out:
    ObDereferenceObject(Object);
    return Status;
}

NTSTATUS NtSetSecurityObject(IN ASYNC_STATE AsyncState,
                             IN HANDLE ObjectHandle,
                             IN SECURITY_INFORMATION SecurityInformationClass,
                             IN PSECURITY_DESCRIPTOR SecurityDescriptor)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    if (!SepValidSecurityInformation(SecurityInformationClass, TRUE) ||
	SecurityDescriptor == NULL) {
	return STATUS_INVALID_PARAMETER;
    }

    POBJECT Object = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, ObjectHandle,
				      SepSetSecurityAccess(SecurityInformationClass),
				      OBJECT_TYPE_ANY, &Object, NULL));

    POBJECT_HEADER Header = OBJECT_TO_OBJECT_HEADER(Object);
    PSECURITY_DESCRIPTOR NewDescriptor = NULL;
    NTSTATUS Status = STATUS_SUCCESS;
    SECURITY_DESCRIPTOR_CONTROL Control;
    ULONG Revision;

    Status = RtlGetControlSecurityDescriptor(SecurityDescriptor, &Control,
					     &Revision);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    if (!(Control & SE_SELF_RELATIVE)) {
	Status = STATUS_BAD_DESCRIPTOR_FORMAT;
	goto out;
    }

    PSID Owner = NULL;
    BOOLEAN OwnerDefaulted = FALSE;
    PSID Group = NULL;
    BOOLEAN GroupDefaulted = FALSE;
    if (SecurityInformationClass & OWNER_SECURITY_INFORMATION) {
	Status = RtlGetOwnerSecurityDescriptor(SecurityDescriptor, &Owner,
					       &OwnerDefaulted);
	if (!NT_SUCCESS(Status) || Owner == NULL) {
	    Status = NT_SUCCESS(Status) ? STATUS_INVALID_SECURITY_DESCR : Status;
	    goto out;
	}
    }
    if (SecurityInformationClass & GROUP_SECURITY_INFORMATION) {
	Status = RtlGetGroupSecurityDescriptor(SecurityDescriptor, &Group,
					       &GroupDefaulted);
	if (!NT_SUCCESS(Status) || Group == NULL) {
	    Status = NT_SUCCESS(Status) ? STATUS_INVALID_SECURITY_DESCR : Status;
	    goto out;
	}
    }

    ULONG InputLength = RtlLengthSecurityDescriptor(SecurityDescriptor);
    if (!RtlValidRelativeSecurityDescriptor(SecurityDescriptor, InputLength, 0)) {
	if ((SecurityInformationClass & OWNER_SECURITY_INFORMATION) &&
	    !SepValidSidStructure(Owner)) {
	    Status = STATUS_INVALID_OWNER;
	} else if ((SecurityInformationClass & GROUP_SECURITY_INFORMATION) &&
		   !SepValidSidStructure(Group)) {
	    Status = STATUS_INVALID_PRIMARY_GROUP;
	} else {
	    Status = STATUS_INVALID_SECURITY_DESCR;
	}
	goto out;
    }

    SEP_SD_PARTS ModificationParts;
    Status = SepParseSecurityDescriptor(SecurityDescriptor, &ModificationParts);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }

    SEP_SD_PARTS Current = {};
    if (Header->SecurityDescriptor != NULL) {
	Status = SepParseSecurityDescriptor(Header->SecurityDescriptor, &Current);
	if (!NT_SUCCESS(Status)) {
	    goto out;
	}
    }

    SEP_SD_PARTS Result = Current;
    if (SecurityInformationClass & OWNER_SECURITY_INFORMATION) {
	Result.Owner = ModificationParts.Owner;
	Result.OwnerLength = ModificationParts.OwnerLength;
	Result.OwnerDefaulted = ModificationParts.OwnerDefaulted;
    }
    if (SecurityInformationClass & GROUP_SECURITY_INFORMATION) {
	Result.Group = ModificationParts.Group;
	Result.GroupLength = ModificationParts.GroupLength;
	Result.GroupDefaulted = ModificationParts.GroupDefaulted;
    }
    if (SecurityInformationClass & DACL_SECURITY_INFORMATION) {
	Result.DaclPresent = ModificationParts.DaclPresent;
	Result.Dacl = ModificationParts.Dacl;
	Result.DaclLength = ModificationParts.DaclLength;
	Result.DaclControl = ModificationParts.DaclControl;
    }
    if (SecurityInformationClass & PROTECTED_DACL_SECURITY_INFORMATION) {
	Result.DaclControl |= SE_DACL_PROTECTED;
    }
    if (SecurityInformationClass & UNPROTECTED_DACL_SECURITY_INFORMATION) {
	Result.DaclControl &= ~SE_DACL_PROTECTED;
    }
    if (SecurityInformationClass & SACL_SECURITY_INFORMATION) {
	Result.SaclPresent = ModificationParts.SaclPresent;
	Result.Sacl = ModificationParts.Sacl;
	Result.SaclLength = ModificationParts.SaclLength;
	Result.SaclControl = ModificationParts.SaclControl;
    }
    if (SecurityInformationClass & PROTECTED_SACL_SECURITY_INFORMATION) {
	Result.SaclControl |= SE_SACL_PROTECTED;
    }
    if (SecurityInformationClass & UNPROTECTED_SACL_SECURITY_INFORMATION) {
	Result.SaclControl &= ~SE_SACL_PROTECTED;
    }

    ULONG NewLength = SepSecurityDescriptorRequiredLength(&Result,
							  SEP_ALL_SECURITY_INFORMATION);
    NewDescriptor = ExAllocatePoolWithTag(NewLength, OB_SECURITY_TAG);
    if (NewDescriptor == NULL) {
	Status = STATUS_NO_MEMORY;
	goto out;
    }
    SepWriteSecurityDescriptor(&Result, SEP_ALL_SECURITY_INFORMATION,
			       NewDescriptor, NewLength);

    PSECURITY_DESCRIPTOR OldDescriptor = Header->SecurityDescriptor;
    Header->SecurityDescriptor = NewDescriptor;
    NewDescriptor = NULL;
    if (OldDescriptor != NULL) {
	ExFreePoolWithTag(OldDescriptor, OB_SECURITY_TAG);
    }

out:
    if (NewDescriptor != NULL) {
	ExFreePoolWithTag(NewDescriptor, OB_SECURITY_TAG);
    }
    ObDereferenceObject(Object);
    return Status;
}
