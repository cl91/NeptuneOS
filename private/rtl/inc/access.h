#include <nt.h>

#ifdef _NTOSKRNL_
#define ACCESS_INLINE FORCEINLINE
#define PFILE_OBJECT PIO_FILE_OBJECT
#else
#define ACCESS_INLINE
#endif

/*
 * Access Control Routines
 */
ACCESS_INLINE NTAPI VOID IoSetShareAccess(IN ACCESS_MASK DesiredAccess,
					  IN ULONG DesiredShareAccess,
					  IN OUT PFILE_OBJECT FileObject,
					  OUT PSHARE_ACCESS ShareAccess)
{
    BOOLEAN ReadAccess = DesiredAccess & (FILE_READ_DATA | FILE_EXECUTE);
    BOOLEAN WriteAccess = DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA);
    BOOLEAN DeleteAccess = DesiredAccess & DELETE;

    /* Update basic access */
    FileObject->ReadAccess = ReadAccess;
    FileObject->WriteAccess = WriteAccess;
    FileObject->DeleteAccess = DeleteAccess;

    /* Check if we have no access as all */
    if (!ReadAccess && !WriteAccess && !DeleteAccess) {
        ShareAccess->OpenCount = 0;
        ShareAccess->Readers = 0;
        ShareAccess->Writers = 0;
        ShareAccess->Deleters = 0;
        ShareAccess->SharedRead = 0;
        ShareAccess->SharedWrite = 0;
        ShareAccess->SharedDelete = 0;
    } else {
        BOOLEAN SharedRead = DesiredShareAccess & FILE_SHARE_READ;
        BOOLEAN SharedWrite = DesiredShareAccess & FILE_SHARE_WRITE;
        BOOLEAN SharedDelete = DesiredShareAccess & FILE_SHARE_DELETE;

        FileObject->SharedRead = SharedRead;
        FileObject->SharedWrite = SharedWrite;
        FileObject->SharedDelete = SharedDelete;

        ShareAccess->OpenCount = 1;
        ShareAccess->Readers = ReadAccess;
        ShareAccess->Writers = WriteAccess;
        ShareAccess->Deleters = DeleteAccess;
        ShareAccess->SharedRead = SharedRead;
        ShareAccess->SharedWrite = SharedWrite;
        ShareAccess->SharedDelete = SharedDelete;
    }
}

ACCESS_INLINE NTAPI NTSTATUS IoCheckShareAccess(IN ACCESS_MASK DesiredAccess,
						IN ULONG DesiredShareAccess,
						IN OUT OPTIONAL PFILE_OBJECT FileObject,
						IN OUT PSHARE_ACCESS ShareAccess,
						IN BOOLEAN Update)
{
    BOOLEAN ReadAccess = DesiredAccess & (FILE_READ_DATA | FILE_EXECUTE);
    BOOLEAN WriteAccess = DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA);
    BOOLEAN DeleteAccess = DesiredAccess & DELETE;

    if (FileObject) {
	FileObject->ReadAccess = ReadAccess;
	FileObject->WriteAccess = WriteAccess;
	FileObject->DeleteAccess = DeleteAccess;
    }

    /* Check if we have any access */
    if (ReadAccess || WriteAccess || DeleteAccess) {
        /* Get shared access masks */
        BOOLEAN SharedRead = DesiredShareAccess & FILE_SHARE_READ;
        BOOLEAN SharedWrite = DesiredShareAccess & FILE_SHARE_WRITE;
        BOOLEAN SharedDelete = DesiredShareAccess & FILE_SHARE_DELETE;

        /* Check if the shared access is violated */
        if ((ReadAccess && (ShareAccess->SharedRead < ShareAccess->OpenCount)) ||
            (WriteAccess && (ShareAccess->SharedWrite < ShareAccess->OpenCount)) ||
            (DeleteAccess && (ShareAccess->SharedDelete < ShareAccess->OpenCount)) ||
            (ShareAccess->Readers && !SharedRead) ||
            (ShareAccess->Writers && !SharedWrite) ||
            (ShareAccess->Deleters && !SharedDelete)) {
            /* Sharing violation, fail */
            return STATUS_SHARING_VIOLATION;
        }

	if (FileObject) {
	    /* Set them */
	    FileObject->SharedRead = SharedRead;
	    FileObject->SharedWrite = SharedWrite;
	    FileObject->SharedDelete = SharedDelete;
	}

        /* It's not, check if caller wants us to update it */
        if (Update) {
            ShareAccess->OpenCount++;

            ShareAccess->Readers += ReadAccess;
            ShareAccess->Writers += WriteAccess;
            ShareAccess->Deleters += DeleteAccess;
            ShareAccess->SharedRead += SharedRead;
            ShareAccess->SharedWrite += SharedWrite;
            ShareAccess->SharedDelete += SharedDelete;
        }
    }
    return STATUS_SUCCESS;
}

ACCESS_INLINE NTAPI VOID IoUpdateShareAccess(IN PFILE_OBJECT FileObject,
					     IN OUT PSHARE_ACCESS ShareAccess)
{
    if (FileObject->ReadAccess || FileObject->WriteAccess || FileObject->DeleteAccess) {
        ShareAccess->OpenCount++;

        ShareAccess->Readers += FileObject->ReadAccess;
        ShareAccess->Writers += FileObject->WriteAccess;
        ShareAccess->Deleters += FileObject->DeleteAccess;
        ShareAccess->SharedRead += FileObject->SharedRead;
        ShareAccess->SharedWrite += FileObject->SharedWrite;
        ShareAccess->SharedDelete += FileObject->SharedDelete;
    }
}

ACCESS_INLINE NTAPI VOID IoRemoveShareAccess(IN PFILE_OBJECT FileObject,
					     IN OUT PSHARE_ACCESS ShareAccess)
{
    if (FileObject->ReadAccess || FileObject->WriteAccess || FileObject->DeleteAccess) {
        ShareAccess->OpenCount--;

        ShareAccess->Readers -= FileObject->ReadAccess;
        ShareAccess->Writers -= FileObject->WriteAccess;
        ShareAccess->Deleters -= FileObject->DeleteAccess;
        ShareAccess->SharedRead -= FileObject->SharedRead;
        ShareAccess->SharedWrite -= FileObject->SharedWrite;
        ShareAccess->SharedDelete -= FileObject->SharedDelete;
    }
}

#undef ACCESS_INLINE
#ifdef _NTOSKRNL_
#undef PFILE_OBJECT
#endif
