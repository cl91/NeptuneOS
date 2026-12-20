#include "../tests.h"
#include "../../se/sepriv.h"

static ULONG SepTestRoundUp(IN ULONG Value, IN ULONG Alignment)
{
    return (Value + Alignment - 1) & ~(Alignment - 1);
}

static ULONG SepTestBuildAcl(OUT PUCHAR Buffer, IN ULONG BufferSize, IN PSID Sid,
			     IN UCHAR AceType)
{
    assert(BufferSize >= sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + RtlLengthSid(Sid));
    RtlZeroMemory(Buffer, BufferSize);
    PACL Acl = (PACL)Buffer;
    PACCESS_ALLOWED_ACE Ace = (PACCESS_ALLOWED_ACE)(Acl + 1);
    ULONG SidLength = RtlLengthSid(Sid);
    Acl->AclRevision = ACL_REVISION;
    Acl->AclSize = sizeof(ACL) + FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart) + SidLength;
    Acl->AceCount = 1;
    Ace->Header.AceType = AceType;
    Ace->Header.AceSize = FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart) + SidLength;
    Ace->Mask = GENERIC_READ;
    RtlCopyMemory(&Ace->SidStart, Sid, SidLength);
    return Acl->AclSize;
}

static ULONG SepTestBuildDescriptor(OUT PUCHAR Buffer, IN ULONG BufferSize, IN PSID Owner,
				    IN PSID Group, IN PACL Dacl, IN PACL Sacl,
				    IN SECURITY_DESCRIPTOR_CONTROL Control)
{
    RtlZeroMemory(Buffer, BufferSize);
    PISECURITY_DESCRIPTOR_RELATIVE Descriptor = (PVOID)Buffer;
    assert(NT_SUCCESS(RtlCreateSecurityDescriptorRelative(Descriptor,
							  SECURITY_DESCRIPTOR_REVISION)));
    Descriptor->Control |= Control;
    ULONG Current = sizeof(*Descriptor);

    if (Owner != NULL) {
	assert(BufferSize - Current >= RtlLengthSid(Owner));
	Descriptor->Owner = Current;
	RtlCopyMemory(Buffer + Current, Owner, RtlLengthSid(Owner));
	Current += SepTestRoundUp(RtlLengthSid(Owner), sizeof(ULONG));
    }
    if (Group != NULL) {
	assert(BufferSize - Current >= RtlLengthSid(Group));
	Descriptor->Group = Current;
	RtlCopyMemory(Buffer + Current, Group, RtlLengthSid(Group));
	Current += SepTestRoundUp(RtlLengthSid(Group), sizeof(ULONG));
    }
    if (Dacl != NULL) {
	assert(BufferSize - Current >= Dacl->AclSize);
	Descriptor->Dacl = Current;
	RtlCopyMemory(Buffer + Current, Dacl, Dacl->AclSize);
	Current += SepTestRoundUp(Dacl->AclSize, sizeof(ULONG));
    }
    if (Sacl != NULL) {
	assert(BufferSize - Current >= Sacl->AclSize);
	Descriptor->Sacl = Current;
	RtlCopyMemory(Buffer + Current, Sacl, Sacl->AclSize);
	Current += SepTestRoundUp(Sacl->AclSize, sizeof(ULONG));
    }
    return Current;
}

static VOID SepTestCheckEmptyDescriptor(IN PISECURITY_DESCRIPTOR_RELATIVE Descriptor)
{
    assert(Descriptor->Revision == SECURITY_DESCRIPTOR_REVISION);
    assert(Descriptor->Sbz1 == 0);
    assert(Descriptor->Control == SE_SELF_RELATIVE);
    assert(Descriptor->Owner == 0);
    assert(Descriptor->Group == 0);
    assert(Descriptor->Dacl == 0);
    assert(Descriptor->Sacl == 0);
}

VOID TestSeSecurityObject()
{
    PROCESS Process = {};
    ObInitializeHandleTable(&Process.HandleTable);
    THREAD Thread = {
	.Process = &Process,
    };
    ASYNC_CONTEXT AsyncContext = {
	.Thread = &Thread,
    };
    ASYNC_STATE AsyncState = {
	.AsyncContext = &AsyncContext,
    };

    PEVENT_OBJECT Event = NULL;
    HANDLE Handle = NULL;
    PHANDLE_TABLE_ENTRY Entry = NULL;
    assert(NT_SUCCESS(
	ExCreateEvent(&Process, SynchronizationEvent,
		      READ_CONTROL | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY, 0,
		      &Event, &Handle, &Entry)));
    ObMakeTemporaryObject(Event);

    UCHAR Buffer[256];
    ULONG RequiredLength = 0;
    ULONG Length;
    SECURITY_INFORMATION AllInformation = OWNER_SECURITY_INFORMATION |
					  GROUP_SECURITY_INFORMATION |
					  DACL_SECURITY_INFORMATION |
					  SACL_SECURITY_INFORMATION;

    /* Empty objects produce a minimal self-relative descriptor. */
    memset(Buffer, 0xA5, sizeof(Buffer));
    assert(NtQuerySecurityObject(AsyncState, Handle, AllInformation, NULL, 0,
				 &RequiredLength) == STATUS_BUFFER_TOO_SMALL);
    assert(RequiredLength == sizeof(SECURITY_DESCRIPTOR_RELATIVE));
    assert(NtQuerySecurityObject(AsyncState, Handle, AllInformation, Buffer,
				 RequiredLength - 1,
				 &RequiredLength) == STATUS_BUFFER_TOO_SMALL);
    assert(RequiredLength == sizeof(SECURITY_DESCRIPTOR_RELATIVE));
    for (ULONG i = 0; i < sizeof(Buffer); i++) {
	assert(Buffer[i] == 0xA5);
    }

    Length = RequiredLength + 8;
    memset(Buffer, 0xA5, sizeof(Buffer));
    assert(NT_SUCCESS(NtQuerySecurityObject(AsyncState, Handle, AllInformation, Buffer,
					    Length, &RequiredLength)));
    assert(RequiredLength == sizeof(SECURITY_DESCRIPTOR_RELATIVE));
    SepTestCheckEmptyDescriptor((PISECURITY_DESCRIPTOR_RELATIVE)Buffer);
    for (ULONG i = RequiredLength; i < sizeof(Buffer); i++) {
	assert(Buffer[i] == 0xA5);
    }

    assert(NtQuerySecurityObject(AsyncState, Handle, LABEL_SECURITY_INFORMATION, Buffer,
				 sizeof(Buffer),
				 &RequiredLength) == STATUS_INVALID_PARAMETER);

    /* A handle with only READ_CONTROL can query the DACL but not the SACL. */
    HANDLE ReadHandle = NULL;
    PHANDLE_TABLE_ENTRY ReadEntry = NULL;
    assert(NT_SUCCESS(ObCreateHandle(&Process, Event, READ_CONTROL, 0, FALSE, &ReadHandle,
				     &ReadEntry)));
    assert(NT_SUCCESS(NtQuerySecurityObject(AsyncState, ReadHandle,
					    OWNER_SECURITY_INFORMATION, Buffer,
					    sizeof(Buffer), &RequiredLength)));
    assert(NtQuerySecurityObject(AsyncState, ReadHandle, SACL_SECURITY_INFORMATION,
				 Buffer, sizeof(Buffer),
				 &RequiredLength) == STATUS_ACCESS_DENIED);

    /* ACCESS_SYSTEM_SECURITY alone is sufficient for querying the SACL. */
    HANDLE SaclHandle = NULL;
    PHANDLE_TABLE_ENTRY SaclEntry = NULL;
    assert(NT_SUCCESS(ObCreateHandle(&Process, Event, ACCESS_SYSTEM_SECURITY, 0, FALSE,
				     &SaclHandle, &SaclEntry)));
    assert(NT_SUCCESS(NtQuerySecurityObject(AsyncState, SaclHandle,
					    SACL_SECURITY_INFORMATION, Buffer,
					    sizeof(Buffer), &RequiredLength)));
    assert(NtQuerySecurityObject(AsyncState, SaclHandle, DACL_SECURITY_INFORMATION,
				 Buffer, sizeof(Buffer),
				 &RequiredLength) == STATUS_ACCESS_DENIED);

    UCHAR OwnerSidBuffer[SECURITY_MAX_SID_SIZE] = {};
    UCHAR GroupSidBuffer[SECURITY_MAX_SID_SIZE] = {};
    UCHAR NewOwnerSidBuffer[SECURITY_MAX_SID_SIZE] = {};
    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY WorldAuthority = SECURITY_WORLD_SID_AUTHORITY;
    PSID OwnerSid = (PSID)OwnerSidBuffer;
    PSID GroupSid = (PSID)GroupSidBuffer;
    PSID NewOwnerSid = (PSID)NewOwnerSidBuffer;
    assert(NT_SUCCESS(RtlInitializeSid(OwnerSid, &NtAuthority, 1)));
    *RtlSubAuthoritySid(OwnerSid, 0) = SECURITY_LOCAL_SYSTEM_RID;
    assert(NT_SUCCESS(RtlInitializeSid(GroupSid, &NtAuthority, 2)));
    *RtlSubAuthoritySid(GroupSid, 0) = SECURITY_BUILTIN_DOMAIN_RID;
    *RtlSubAuthoritySid(GroupSid, 1) = DOMAIN_ALIAS_RID_ADMINS;
    assert(NT_SUCCESS(RtlInitializeSid(NewOwnerSid, &WorldAuthority, 1)));
    *RtlSubAuthoritySid(NewOwnerSid, 0) = SECURITY_WORLD_RID;

    UCHAR DaclBuffer[64];
    ULONG DaclSize = SepTestBuildAcl(DaclBuffer, sizeof(DaclBuffer), OwnerSid,
				     ACCESS_ALLOWED_ACE_TYPE);
    PACL Dacl = (PACL)DaclBuffer;

    UCHAR SaclBuffer[64];
    ULONG SaclSize = SepTestBuildAcl(SaclBuffer, sizeof(SaclBuffer), GroupSid,
				     SYSTEM_AUDIT_ACE_TYPE);
    PACL Sacl = (PACL)SaclBuffer;

    UCHAR SecurityDescriptorBuffer[256];
    ULONG SecurityDescriptorLength = SepTestBuildDescriptor(
	SecurityDescriptorBuffer, sizeof(SecurityDescriptorBuffer), OwnerSid, GroupSid,
	Dacl, Sacl,
	SE_OWNER_DEFAULTED | SE_GROUP_DEFAULTED | SE_DACL_PRESENT | SE_SACL_PRESENT);
    PSECURITY_DESCRIPTOR SecurityDescriptor = (PSECURITY_DESCRIPTOR)
	SecurityDescriptorBuffer;
    assert(NT_SUCCESS(NtSetSecurityObject(AsyncState, Handle,
					  AllInformation, SecurityDescriptor)));

    assert(NT_SUCCESS(NtQuerySecurityObject(AsyncState, Handle, AllInformation, Buffer,
					    sizeof(Buffer), &RequiredLength)));
    assert(RequiredLength == SecurityDescriptorLength);
    PISECURITY_DESCRIPTOR_RELATIVE Relative = (PVOID)Buffer;
    SECURITY_DESCRIPTOR_CONTROL ExpectedControl = SE_SELF_RELATIVE | SE_OWNER_DEFAULTED |
						  SE_GROUP_DEFAULTED | SE_DACL_PRESENT |
						  SE_SACL_PRESENT;
    assert((Relative->Control & ExpectedControl) == ExpectedControl);

    PSID QueryOwner = NULL;
    PSID QueryGroup = NULL;
    BOOLEAN Defaulted = FALSE;
    assert(NT_SUCCESS(RtlGetOwnerSecurityDescriptor(Buffer, &QueryOwner, &Defaulted)));
    assert(Defaulted);
    assert(RtlEqualSid(QueryOwner, OwnerSid));
    assert(NT_SUCCESS(RtlGetGroupSecurityDescriptor(Buffer, &QueryGroup, &Defaulted)));
    assert(Defaulted);
    assert(RtlEqualSid(QueryGroup, GroupSid));

    BOOLEAN Present = FALSE;
    PACL QueryAcl = NULL;
    assert(NT_SUCCESS(RtlGetDaclSecurityDescriptor(Buffer, &Present,
						   &QueryAcl, &Defaulted)));
    assert(Present && !Defaulted);
    assert(QueryAcl != NULL && QueryAcl->AclSize == DaclSize);
    assert(memcmp(QueryAcl, Dacl, DaclSize) == 0);
    assert(NT_SUCCESS(RtlGetSaclSecurityDescriptor(Buffer, &Present,
						   &QueryAcl, &Defaulted)));
    assert(Present && !Defaulted);
    assert(QueryAcl != NULL && QueryAcl->AclSize == SaclSize);
    assert(memcmp(QueryAcl, Sacl, SaclSize) == 0);

    assert(NtSetSecurityObject(AsyncState, ReadHandle, DACL_SECURITY_INFORMATION,
			       SecurityDescriptor) == STATUS_ACCESS_DENIED);
    assert(NtSetSecurityObject(AsyncState, ReadHandle, OWNER_SECURITY_INFORMATION,
			       SecurityDescriptor) == STATUS_ACCESS_DENIED);
    assert(NtSetSecurityObject(AsyncState, ReadHandle, SACL_SECURITY_INFORMATION,
			       SecurityDescriptor) == STATUS_ACCESS_DENIED);
    assert(NtSetSecurityObject(AsyncState, SaclHandle, DACL_SECURITY_INFORMATION,
			       SecurityDescriptor) == STATUS_ACCESS_DENIED);
    assert(NT_SUCCESS(NtSetSecurityObject(AsyncState, SaclHandle,
					  SACL_SECURITY_INFORMATION,
					  SecurityDescriptor)));

    /* Replacing the DACL with a present NULL protected DACL preserves the
     * owner, group, and SACL. */
    UCHAR NullDaclDescriptorBuffer[sizeof(SECURITY_DESCRIPTOR_RELATIVE)];
    ULONG NullDaclLength = SepTestBuildDescriptor(NullDaclDescriptorBuffer,
						  sizeof(NullDaclDescriptorBuffer), NULL,
						  NULL, NULL, NULL,
						  SE_DACL_PRESENT | SE_DACL_PROTECTED);
    assert(NullDaclLength == sizeof(SECURITY_DESCRIPTOR_RELATIVE));
    assert(NT_SUCCESS(NtSetSecurityObject(AsyncState, Handle,
					  DACL_SECURITY_INFORMATION |
					  PROTECTED_DACL_SECURITY_INFORMATION,
					  (PSECURITY_DESCRIPTOR)NullDaclDescriptorBuffer)));

    assert(NT_SUCCESS(NtQuerySecurityObject(AsyncState, Handle, AllInformation, Buffer,
					    sizeof(Buffer), &RequiredLength)));
    assert(NT_SUCCESS(RtlGetOwnerSecurityDescriptor(Buffer, &QueryOwner, &Defaulted)));
    assert(RtlEqualSid(QueryOwner, OwnerSid));
    assert(NT_SUCCESS(RtlGetGroupSecurityDescriptor(Buffer, &QueryGroup, &Defaulted)));
    assert(RtlEqualSid(QueryGroup, GroupSid));
    assert(NT_SUCCESS(RtlGetDaclSecurityDescriptor(Buffer, &Present, &QueryAcl, &Defaulted)));
    assert(Present && QueryAcl == NULL);
    Relative = (PVOID)Buffer;
    assert(Relative->Control & SE_DACL_PROTECTED);
    assert(NT_SUCCESS(RtlGetSaclSecurityDescriptor(Buffer, &Present, &QueryAcl, &Defaulted)));
    assert(Present && QueryAcl != NULL && memcmp(QueryAcl, Sacl, SaclSize) == 0);

    assert(NT_SUCCESS(NtSetSecurityObject(AsyncState, Handle,
					  UNPROTECTED_DACL_SECURITY_INFORMATION,
					  (PSECURITY_DESCRIPTOR)NullDaclDescriptorBuffer)));
    assert(NT_SUCCESS(NtQuerySecurityObject(AsyncState, Handle, DACL_SECURITY_INFORMATION,
					    Buffer, sizeof(Buffer), &RequiredLength)));
    assert(NT_SUCCESS(RtlGetDaclSecurityDescriptor(Buffer, &Present, &QueryAcl, &Defaulted)));
    assert(Present && QueryAcl == NULL);
    Relative = (PVOID)Buffer;
    assert(!(Relative->Control & SE_DACL_PROTECTED));

    /* Updating just the owner preserves every other component. */
    UCHAR OwnerDescriptorBuffer[64];
    SepTestBuildDescriptor(OwnerDescriptorBuffer, sizeof(OwnerDescriptorBuffer),
			   NewOwnerSid, NULL, NULL, NULL, SE_OWNER_DEFAULTED);
    assert(NT_SUCCESS(NtSetSecurityObject(AsyncState, Handle, OWNER_SECURITY_INFORMATION,
					  (PSECURITY_DESCRIPTOR)OwnerDescriptorBuffer)));
    assert(NT_SUCCESS(NtQuerySecurityObject(AsyncState, Handle, AllInformation, Buffer,
					    sizeof(Buffer), &RequiredLength)));
    assert(NT_SUCCESS(RtlGetOwnerSecurityDescriptor(Buffer, &QueryOwner, &Defaulted)));
    assert(Defaulted);
    assert(RtlEqualSid(QueryOwner, NewOwnerSid));
    assert(NT_SUCCESS(RtlGetGroupSecurityDescriptor(Buffer, &QueryGroup, &Defaulted)));
    assert(RtlEqualSid(QueryGroup, GroupSid));
    assert(NT_SUCCESS(RtlGetSaclSecurityDescriptor(Buffer, &Present, &QueryAcl, &Defaulted)));
    assert(Present && QueryAcl != NULL && memcmp(QueryAcl, Sacl, SaclSize) == 0);

    /* Reject malformed descriptors and incomplete owner/group updates. */
    SECURITY_DESCRIPTOR AbsoluteDescriptor;
    assert(NT_SUCCESS(RtlCreateSecurityDescriptor(&AbsoluteDescriptor,
						  SECURITY_DESCRIPTOR_REVISION)));
    assert(NtSetSecurityObject(AsyncState, Handle, OWNER_SECURITY_INFORMATION,
			       &AbsoluteDescriptor) == STATUS_BAD_DESCRIPTOR_FORMAT);
    AbsoluteDescriptor.Revision = SECURITY_DESCRIPTOR_REVISION + 1;
    assert(NtSetSecurityObject(AsyncState, Handle, OWNER_SECURITY_INFORMATION,
			       &AbsoluteDescriptor) == STATUS_UNKNOWN_REVISION);

    assert(NtSetSecurityObject(AsyncState, Handle, GROUP_SECURITY_INFORMATION,
			       (PSECURITY_DESCRIPTOR)NullDaclDescriptorBuffer) ==
	   STATUS_INVALID_SECURITY_DESCR);
    assert(NtSetSecurityObject(AsyncState, Handle, 0,
			       (PSECURITY_DESCRIPTOR)NullDaclDescriptorBuffer) ==
	   STATUS_INVALID_PARAMETER);

    UCHAR BadSidBuffer[SECURITY_MAX_SID_SIZE] = {};
    PSID BadSid = (PSID)BadSidBuffer;
    assert(NT_SUCCESS(RtlInitializeSid(BadSid, &NtAuthority, 1)));
    ((PISID)BadSid)->Revision = SID_REVISION + 1;
    UCHAR BadSidDescriptorBuffer[64];
    SepTestBuildDescriptor(BadSidDescriptorBuffer, sizeof(BadSidDescriptorBuffer), BadSid,
			   NULL, NULL, NULL, 0);
    assert(NtSetSecurityObject(AsyncState, Handle, OWNER_SECURITY_INFORMATION,
			       (PSECURITY_DESCRIPTOR)BadSidDescriptorBuffer) ==
	   STATUS_INVALID_OWNER);

    /* Verify the descriptor is owned by the object and freed with it. */
    POBJECT_HEADER Header = OBJECT_TO_OBJECT_HEADER(Event);
    assert(Header->SecurityDescriptor != NULL);
    assert(ExCheckPoolObjectTag(Header->SecurityDescriptor, OB_SECURITY_TAG));

    ObRemoveHandle(SaclEntry);
    ObRemoveHandle(ReadEntry);
    ObRemoveHandle(Entry);
    assert(!Process.HandleTable.Tree.BalancedRoot);
}
