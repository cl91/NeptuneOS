/*
 * COPYRIGHT:         See COPYING in the top level directory
 * PROJECT:           ReactOS system libraries
 * PURPOSE:           Security descriptor functions
 * FILE:              lib/rtl/sd.c
 * PROGRAMER:         David Welch <welch@cwcom.net>
 */

/* INCLUDES *****************************************************************/

#include "rtlp.h"
#include "sd.h"

/*
 * @implemented
 */
NTAPI BOOLEAN RtlGetSecurityDescriptorRMControl(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
						OUT PUCHAR RMControl)
{
    PISECURITY_DESCRIPTOR Sd = (PISECURITY_DESCRIPTOR)SecurityDescriptor;

    /* Check if there's no valid RM control */
    if (!(Sd->Control & SE_RM_CONTROL_VALID)) {
	/* Fail and return nothing */
	*RMControl = 0;
	return FALSE;
    }

    /* Return it, ironically the member is "should be zero" */
    *RMControl = Sd->Sbz1;
    return TRUE;
}

/*
 * @implemented
 */
NTAPI VOID RtlSetSecurityDescriptorRMControl(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
					     IN PUCHAR RMControl)
{
    PISECURITY_DESCRIPTOR Sd = (PISECURITY_DESCRIPTOR)SecurityDescriptor;

    /* RM Control is being cleared or set */
    if (!RMControl) {
	/* Clear it */
	Sd->Control &= ~SE_RM_CONTROL_VALID;
	Sd->Sbz1 = 0;
    } else {
	/* Set it */
	Sd->Control |= SE_RM_CONTROL_VALID;
	Sd->Sbz1 = *RMControl;
    }
}

/*
 * @implemented
 */
NTAPI NTSTATUS RtlSetAttributesSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor,
						  IN SECURITY_DESCRIPTOR_CONTROL Control,
						  OUT PULONG Revision)
{
    PISECURITY_DESCRIPTOR Sd = (PISECURITY_DESCRIPTOR)SecurityDescriptor;

    /* Always return revision, even if invalid */
    *Revision = Sd->Revision;

    /* Fail on invalid revision */
    if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION)
	return STATUS_UNKNOWN_REVISION;

    /* Mask out flags which are not attributes */
    Control &= SE_DACL_UNTRUSTED | SE_SERVER_SECURITY | SE_DACL_AUTO_INHERIT_REQ |
	SE_SACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED |
	SE_SACL_AUTO_INHERITED | SE_DACL_PROTECTED | SE_SACL_PROTECTED;

    /* Call the newer API */
    return RtlSetControlSecurityDescriptor(SecurityDescriptor, Control, Control);
}

/*
 * @implemented
 */
NTAPI NTSTATUS
RtlCopySecurityDescriptor(IN PSECURITY_DESCRIPTOR pSourceSecurityDescriptor,
			  OUT PSECURITY_DESCRIPTOR *pDestinationSecurityDescriptor)
{
    PSID Owner, Group;
    PACL Dacl, Sacl;
    DWORD OwnerLength, GroupLength, DaclLength, SaclLength, TotalLength;
    PISECURITY_DESCRIPTOR Sd = pSourceSecurityDescriptor;

    /* Get all the components */
    RtlpQuerySecurityDescriptor(Sd, &Owner, &OwnerLength, &Group, &GroupLength, &Dacl,
				&DaclLength, &Sacl, &SaclLength);

    /* Add up their lengths */
    TotalLength = sizeof(SECURITY_DESCRIPTOR_RELATIVE) + OwnerLength + GroupLength +
	DaclLength + SaclLength;

    /* Allocate a copy */
    *pDestinationSecurityDescriptor = RtlAllocateHeap(RtlGetProcessHeap(), 0,
						      TotalLength);
    if (*pDestinationSecurityDescriptor == NULL)
	return STATUS_NO_MEMORY;

    /* Copy the old in the new */
    RtlCopyMemory(*pDestinationSecurityDescriptor, Sd, TotalLength);

    /* All good */
    return STATUS_SUCCESS;
}

/*
 * @implemented
 */
NTAPI BOOLEAN RtlValidSecurityDescriptor(IN PSECURITY_DESCRIPTOR SecurityDescriptor)
{
    PISECURITY_DESCRIPTOR Sd = (PISECURITY_DESCRIPTOR)SecurityDescriptor;
    PSID Owner, Group;
    PACL Sacl, Dacl;

    __try {
	/* Fail on bad revisions */
	if (Sd->Revision != SECURITY_DESCRIPTOR_REVISION)
	    return FALSE;

	/* Owner SID must be valid if present */
	Owner = SepGetOwnerFromDescriptor(Sd);
	if ((Owner) && (!RtlValidSid(Owner)))
	    return FALSE;

	/* Group SID must be valid if present */
	Group = SepGetGroupFromDescriptor(Sd);
	if ((Group) && (!RtlValidSid(Group)))
	    return FALSE;

	/* DACL must be valid if present */
	Dacl = SepGetDaclFromDescriptor(Sd);
	if ((Dacl) && (!RtlValidAcl(Dacl)))
	    return FALSE;

	/* SACL must be valid if present */
	Sacl = SepGetSaclFromDescriptor(Sd);
	if ((Sacl) && (!RtlValidAcl(Sacl)))
	    return FALSE;
    } __except(EXCEPTION_EXECUTE_HANDLER) {
	/* Access fault, bail out */
	return FALSE;
    }

    /* All good */
    return TRUE;
}

/* EOF */
