#include "umtests.h"

#define SECURITY_TEST_CHECK(Expression)                                    \
    do {                                                                   \
	if (!(Expression)) {                                               \
	    VgaPrint("Security test check failed at line %d\n", __LINE__); \
	    Status = STATUS_UNSUCCESSFUL;                                  \
	    goto out;                                                      \
	}                                                                  \
    } while (0)

static BOOLEAN SecuritySidInBuffer(IN PVOID Buffer, IN ULONG BufferLength,
				   IN ULONG Offset, IN PSID Expected)
{
    if (Offset < sizeof(SECURITY_DESCRIPTOR_RELATIVE) || Offset >= BufferLength ||
	(Offset % sizeof(ULONG)) != 0) {
	return FALSE;
    }
    ULONG Remaining = BufferLength - Offset;
    if (Remaining < FIELD_OFFSET(SID, SubAuthority)) {
	return FALSE;
    }
    PISID Sid = (PISID)((PUCHAR)Buffer + Offset);
    if (Sid->Revision != SID_REVISION ||
	Sid->SubAuthorityCount > SID_MAX_SUB_AUTHORITIES) {
	return FALSE;
    }
    ULONG SidLength = FIELD_OFFSET(SID, SubAuthority) +
		      Sid->SubAuthorityCount * sizeof(Sid->SubAuthority[0]);
    return SidLength <= Remaining && RtlEqualSid(Sid, Expected);
}

NTSTATUS TestSecurityObject(VOID)
{
    NTSTATUS Status = STATUS_SUCCESS;
    HANDLE Handle = NULL;
    HANDLE ReadHandle = NULL;
    HANDLE SaclHandle = NULL;

    SECURITY_INFORMATION AllInformation = OWNER_SECURITY_INFORMATION |
					  GROUP_SECURITY_INFORMATION |
					  DACL_SECURITY_INFORMATION |
					  SACL_SECURITY_INFORMATION;
    ACCESS_MASK AllAccess = READ_CONTROL | WRITE_DAC | WRITE_OWNER |
			    ACCESS_SYSTEM_SECURITY;

    Status = NtCreateEvent(&Handle, AllAccess, NULL, SynchronizationEvent, FALSE);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));

    UCHAR Buffer[512];
    ULONG RequiredLength = 0;
    memset(Buffer, 0xA5, sizeof(Buffer));
    Status = NtQuerySecurityObject(Handle, AllInformation, NULL, 0, &RequiredLength);
    SECURITY_TEST_CHECK(Status == STATUS_BUFFER_TOO_SMALL);
    SECURITY_TEST_CHECK(RequiredLength == sizeof(SECURITY_DESCRIPTOR_RELATIVE));

    Status = NtQuerySecurityObject(Handle, AllInformation, Buffer, RequiredLength - 1,
				   &RequiredLength);
    SECURITY_TEST_CHECK(Status == STATUS_BUFFER_TOO_SMALL);
    SECURITY_TEST_CHECK(RequiredLength == sizeof(SECURITY_DESCRIPTOR_RELATIVE));
    for (ULONG i = 0; i < sizeof(Buffer); i++) {
	SECURITY_TEST_CHECK(Buffer[i] == 0xA5);
    }

    ULONG Capacity = RequiredLength + 16;
    memset(Buffer, 0xA5, sizeof(Buffer));
    Status = NtQuerySecurityObject(Handle, AllInformation, Buffer, Capacity,
				   &RequiredLength);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    SECURITY_TEST_CHECK(RequiredLength == sizeof(SECURITY_DESCRIPTOR_RELATIVE));
    PISECURITY_DESCRIPTOR_RELATIVE Relative = (PVOID)Buffer;
    SECURITY_TEST_CHECK(Relative->Revision == SECURITY_DESCRIPTOR_REVISION);
    SECURITY_TEST_CHECK(Relative->Control == SE_SELF_RELATIVE);
    SECURITY_TEST_CHECK(Relative->Owner == 0);
    SECURITY_TEST_CHECK(Relative->Group == 0);
    SECURITY_TEST_CHECK(Relative->Dacl == 0);
    SECURITY_TEST_CHECK(Relative->Sacl == 0);
    for (ULONG i = RequiredLength; i < sizeof(Buffer); i++) {
	SECURITY_TEST_CHECK(Buffer[i] == 0xA5);
    }

    Status = NtQuerySecurityObject(Handle, LABEL_SECURITY_INFORMATION, Buffer,
				   sizeof(Buffer), &RequiredLength);
    SECURITY_TEST_CHECK(Status == STATUS_INVALID_PARAMETER);

    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY WorldAuthority = SECURITY_WORLD_SID_AUTHORITY;
    UCHAR OwnerSidBuffer[SECURITY_MAX_SID_SIZE] = {};
    UCHAR GroupSidBuffer[SECURITY_MAX_SID_SIZE] = {};
    UCHAR NewOwnerSidBuffer[SECURITY_MAX_SID_SIZE] = {};
    PSID OwnerSid = (PSID)OwnerSidBuffer;
    PSID GroupSid = (PSID)GroupSidBuffer;
    PSID NewOwnerSid = (PSID)NewOwnerSidBuffer;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlInitializeSid(OwnerSid, &NtAuthority, 1)));
    *RtlSubAuthoritySid(OwnerSid, 0) = SECURITY_LOCAL_SYSTEM_RID;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlInitializeSid(GroupSid, &NtAuthority, 2)));
    *RtlSubAuthoritySid(GroupSid, 0) = SECURITY_BUILTIN_DOMAIN_RID;
    *RtlSubAuthoritySid(GroupSid, 1) = DOMAIN_ALIAS_RID_ADMINS;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlInitializeSid(NewOwnerSid, &WorldAuthority, 1)));
    *RtlSubAuthoritySid(NewOwnerSid, 0) = SECURITY_WORLD_RID;

    UCHAR DaclBuffer[128] = {};
    PACL Dacl = (PACL)DaclBuffer;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateAcl(Dacl, sizeof(DaclBuffer), ACL_REVISION)));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlAddAccessAllowedAce(Dacl, ACL_REVISION,
							  GENERIC_READ, OwnerSid)));

    UCHAR SaclBuffer[128] = {};
    PACL Sacl = (PACL)SaclBuffer;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateAcl(Sacl, sizeof(SaclBuffer), ACL_REVISION)));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlAddAuditAccessAce(Sacl, ACL_REVISION,
							DELETE, GroupSid, TRUE, FALSE)));

    SECURITY_DESCRIPTOR Descriptor;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateSecurityDescriptor(&Descriptor,
							       SECURITY_DESCRIPTOR_REVISION)));
    Descriptor.Owner = OwnerSid;
    Descriptor.Group = GroupSid;
    Descriptor.Control |= SE_OWNER_DEFAULTED | SE_GROUP_DEFAULTED;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlSetDaclSecurityDescriptor(&Descriptor, TRUE,
								Dacl, FALSE)));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlSetSaclSecurityDescriptor(&Descriptor, TRUE,
								Sacl, FALSE)));

    Status = NtSetSecurityObject(Handle, AllInformation, &Descriptor);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));

    memset(Buffer, 0xA5, sizeof(Buffer));
    Status = NtQuerySecurityObject(Handle, AllInformation, Buffer, sizeof(Buffer),
				   &RequiredLength);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    SECURITY_TEST_CHECK(RequiredLength < sizeof(Buffer));
    Relative = (PVOID)Buffer;
    SECURITY_DESCRIPTOR_CONTROL ExpectedControl = SE_SELF_RELATIVE | SE_OWNER_DEFAULTED |
						  SE_GROUP_DEFAULTED | SE_DACL_PRESENT |
						  SE_SACL_PRESENT;
    SECURITY_TEST_CHECK((Relative->Control & ExpectedControl) == ExpectedControl);
    SECURITY_TEST_CHECK(SecuritySidInBuffer(Buffer, RequiredLength,
					    Relative->Owner, OwnerSid));
    SECURITY_TEST_CHECK(SecuritySidInBuffer(Buffer, RequiredLength,
					    Relative->Group, GroupSid));

    BOOLEAN Present = FALSE;
    BOOLEAN Defaulted = FALSE;
    PACL QueryAcl = NULL;
    Status = RtlGetDaclSecurityDescriptor(Buffer, &Present, &QueryAcl, &Defaulted);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    SECURITY_TEST_CHECK(Present && !Defaulted && QueryAcl != NULL);
    SECURITY_TEST_CHECK(QueryAcl->AclSize == Dacl->AclSize);
    SECURITY_TEST_CHECK(memcmp(QueryAcl, Dacl, Dacl->AclSize) == 0);

    Status = RtlGetSaclSecurityDescriptor(Buffer, &Present, &QueryAcl, &Defaulted);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    SECURITY_TEST_CHECK(Present && !Defaulted && QueryAcl != NULL);
    SECURITY_TEST_CHECK(QueryAcl->AclSize == Sacl->AclSize);
    SECURITY_TEST_CHECK(memcmp(QueryAcl, Sacl, Sacl->AclSize) == 0);

    /* Too-small buffers must report the exact size and remain untouched. */
    ULONG DescriptorLength = RequiredLength;
    memset(Buffer, 0xA5, sizeof(Buffer));
    Status = NtQuerySecurityObject(Handle, AllInformation, Buffer, DescriptorLength - 1,
				   &RequiredLength);
    SECURITY_TEST_CHECK(Status == STATUS_BUFFER_TOO_SMALL);
    SECURITY_TEST_CHECK(RequiredLength == DescriptorLength);
    for (ULONG i = 0; i < sizeof(Buffer); i++) {
	SECURITY_TEST_CHECK(Buffer[i] == 0xA5);
    }

    memset(Buffer, 0xA5, sizeof(Buffer));
    Status = NtQuerySecurityObject(Handle, AllInformation, Buffer, DescriptorLength,
				   &RequiredLength);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    SECURITY_TEST_CHECK(RequiredLength == DescriptorLength);
    SECURITY_TEST_CHECK(RtlGetDaclSecurityDescriptor(Buffer, &Present, &QueryAcl,
						     &Defaulted) == STATUS_SUCCESS);
    SECURITY_TEST_CHECK(Present && QueryAcl != NULL);
    for (ULONG i = DescriptorLength; i < sizeof(Buffer); i++) {
	SECURITY_TEST_CHECK(Buffer[i] == 0xA5);
    }

    /* Replacing only the DACL preserves the owner, group, and SACL. */
    UCHAR EmptyDaclBuffer[sizeof(ACL)] = {};
    PACL EmptyDacl = (PACL)EmptyDaclBuffer;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateAcl(EmptyDacl,
						sizeof(EmptyDaclBuffer), ACL_REVISION)));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateSecurityDescriptor(&Descriptor,
							       SECURITY_DESCRIPTOR_REVISION)));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlSetDaclSecurityDescriptor(&Descriptor, TRUE,
								EmptyDacl, FALSE)));
    Status = NtSetSecurityObject(Handle, DACL_SECURITY_INFORMATION, &Descriptor);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));

    Status = NtQuerySecurityObject(Handle, AllInformation, Buffer, sizeof(Buffer),
				   &RequiredLength);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    Relative = (PVOID)Buffer;
    SECURITY_TEST_CHECK(SecuritySidInBuffer(Buffer, RequiredLength,
					    Relative->Owner, OwnerSid));
    SECURITY_TEST_CHECK(SecuritySidInBuffer(Buffer, RequiredLength,
					    Relative->Group, GroupSid));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlGetDaclSecurityDescriptor(Buffer, &Present,
								&QueryAcl, &Defaulted)));
    SECURITY_TEST_CHECK(Present && QueryAcl != NULL && QueryAcl->AclSize == sizeof(ACL));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlGetSaclSecurityDescriptor(Buffer, &Present,
								&QueryAcl, &Defaulted)));
    SECURITY_TEST_CHECK(Present && QueryAcl != NULL &&
			QueryAcl->AclSize == Sacl->AclSize);

    /* Present-NULL protected DACLs are preserved. */
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateSecurityDescriptor(&Descriptor,
							       SECURITY_DESCRIPTOR_REVISION)));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlSetDaclSecurityDescriptor(&Descriptor, TRUE,
								NULL, FALSE)));
    Status = NtSetSecurityObject(Handle,
				 DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
				 &Descriptor);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));

    Status = NtQuerySecurityObject(Handle, AllInformation, Buffer, sizeof(Buffer),
				   &RequiredLength);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    Relative = (PVOID)Buffer;
    SECURITY_TEST_CHECK(Relative->Control & SE_DACL_PROTECTED);
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlGetDaclSecurityDescriptor(Buffer, &Present,
								&QueryAcl, &Defaulted)));
    SECURITY_TEST_CHECK(Present && QueryAcl == NULL);
    SECURITY_TEST_CHECK(SecuritySidInBuffer(Buffer, RequiredLength,
					    Relative->Owner, OwnerSid));
    SECURITY_TEST_CHECK(SecuritySidInBuffer(Buffer, RequiredLength,
					    Relative->Group, GroupSid));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlGetSaclSecurityDescriptor(Buffer, &Present,
								&QueryAcl, &Defaulted)));
    SECURITY_TEST_CHECK(Present && QueryAcl != NULL &&
			QueryAcl->AclSize == Sacl->AclSize);

    /* The protected bit can be changed without replacing the DACL. */
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateSecurityDescriptor(&Descriptor,
							       SECURITY_DESCRIPTOR_REVISION)));
    Status = NtSetSecurityObject(Handle, UNPROTECTED_DACL_SECURITY_INFORMATION,
				 &Descriptor);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    Status = NtQuerySecurityObject(Handle, DACL_SECURITY_INFORMATION, Buffer,
				   sizeof(Buffer), &RequiredLength);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    Relative = (PVOID)Buffer;
    SECURITY_TEST_CHECK(!(Relative->Control & SE_DACL_PROTECTED) &&
			(Relative->Control & SE_DACL_PRESENT));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlGetDaclSecurityDescriptor(Buffer, &Present,
								&QueryAcl, &Defaulted)));
    SECURITY_TEST_CHECK(Present && QueryAcl == NULL);

    /* Updating just the owner preserves every other component. */
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateSecurityDescriptor(&Descriptor,
							       SECURITY_DESCRIPTOR_REVISION)));
    Descriptor.Owner = NewOwnerSid;
    Descriptor.Control |= SE_OWNER_DEFAULTED;
    Status = NtSetSecurityObject(Handle, OWNER_SECURITY_INFORMATION, &Descriptor);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    Status = NtQuerySecurityObject(Handle, AllInformation, Buffer, sizeof(Buffer),
				   &RequiredLength);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    Relative = (PVOID)Buffer;
    SECURITY_TEST_CHECK(SecuritySidInBuffer(Buffer, RequiredLength,
					    Relative->Owner, NewOwnerSid));
    SECURITY_TEST_CHECK(SecuritySidInBuffer(Buffer, RequiredLength,
					    Relative->Group, GroupSid));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlGetDaclSecurityDescriptor(Buffer, &Present,
								&QueryAcl, &Defaulted)));
    SECURITY_TEST_CHECK(Present && QueryAcl == NULL);
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlGetSaclSecurityDescriptor(Buffer, &Present,
								&QueryAcl, &Defaulted)));
    SECURITY_TEST_CHECK(Present && QueryAcl != NULL &&
			QueryAcl->AclSize == Sacl->AclSize);

    /* Requested owner and group must be present in the input descriptor. */
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateSecurityDescriptor(&Descriptor,
							       SECURITY_DESCRIPTOR_REVISION)));
    Status = NtSetSecurityObject(Handle, OWNER_SECURITY_INFORMATION, &Descriptor);
    SECURITY_TEST_CHECK(Status == STATUS_INVALID_SECURITY_DESCR);
    Status = NtSetSecurityObject(Handle, GROUP_SECURITY_INFORMATION, &Descriptor);
    SECURITY_TEST_CHECK(Status == STATUS_INVALID_SECURITY_DESCR);
    Status = NtSetSecurityObject(Handle, 0, &Descriptor);
    SECURITY_TEST_CHECK(Status == STATUS_INVALID_PARAMETER);
    Status = NtSetSecurityObject(Handle, LABEL_SECURITY_INFORMATION, &Descriptor);
    SECURITY_TEST_CHECK(Status == STATUS_INVALID_PARAMETER);

    UCHAR BadSidBuffer[SECURITY_MAX_SID_SIZE] = {};
    PSID BadSid = (PSID)BadSidBuffer;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlInitializeSid(BadSid, &NtAuthority, 1)));
    ((PISID)BadSid)->Revision = SID_REVISION + 1;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateSecurityDescriptor(&Descriptor,
							       SECURITY_DESCRIPTOR_REVISION)));
    Descriptor.Owner = BadSid;
    Status = NtSetSecurityObject(Handle, OWNER_SECURITY_INFORMATION, &Descriptor);
    SECURITY_TEST_CHECK(Status == STATUS_INVALID_SECURITY_DESCR);

    UCHAR BadAclBuffer[64] = {};
    PACL BadAcl = (PACL)BadAclBuffer;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateAcl(BadAcl, sizeof(BadAclBuffer), ACL_REVISION)));
    BadAcl->AclRevision = 0;
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlCreateSecurityDescriptor(&Descriptor,
							       SECURITY_DESCRIPTOR_REVISION)));
    SECURITY_TEST_CHECK(NT_SUCCESS(RtlSetDaclSecurityDescriptor(&Descriptor, TRUE,
								BadAcl, FALSE)));
    Status = NtSetSecurityObject(Handle, DACL_SECURITY_INFORMATION, &Descriptor);
    SECURITY_TEST_CHECK(Status == STATUS_INVALID_SECURITY_DESCR);

    Status = NtCreateEvent(&ReadHandle, READ_CONTROL, NULL, SynchronizationEvent, FALSE);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    Status = NtQuerySecurityObject(ReadHandle, OWNER_SECURITY_INFORMATION, Buffer,
				   sizeof(Buffer), &RequiredLength);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    Status = NtQuerySecurityObject(ReadHandle, SACL_SECURITY_INFORMATION, Buffer,
				   sizeof(Buffer), &RequiredLength);
    SECURITY_TEST_CHECK(Status == STATUS_ACCESS_DENIED);
    Status = NtSetSecurityObject(ReadHandle, DACL_SECURITY_INFORMATION,
				 &(SECURITY_DESCRIPTOR) {
				     .Revision = SECURITY_DESCRIPTOR_REVISION,
				 });
    SECURITY_TEST_CHECK(Status == STATUS_ACCESS_DENIED);

    Status = NtCreateEvent(&SaclHandle, ACCESS_SYSTEM_SECURITY, NULL,
			   SynchronizationEvent, FALSE);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    Status = NtQuerySecurityObject(SaclHandle, SACL_SECURITY_INFORMATION, Buffer,
				   sizeof(Buffer), &RequiredLength);
    SECURITY_TEST_CHECK(NT_SUCCESS(Status));
    Status = NtQuerySecurityObject(SaclHandle, DACL_SECURITY_INFORMATION, Buffer,
				   sizeof(Buffer), &RequiredLength);
    SECURITY_TEST_CHECK(Status == STATUS_ACCESS_DENIED);

    Status = STATUS_SUCCESS;

out:
    if (SaclHandle != NULL) {
	NtClose(SaclHandle);
    }
    if (ReadHandle != NULL) {
	NtClose(ReadHandle);
    }
    if (Handle != NULL) {
	NtClose(Handle);
    }
    return Status;
}
