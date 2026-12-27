#include <wdmp.h>
#include <access.h>

/* List of all file objects created by this driver */
LIST_ENTRY IopFileObjectList;

NTSTATUS IopCreateFileObject(IN PIO_PACKET IoPacket,
			     IN PDEVICE_OBJECT DeviceObject,
			     IN PFILE_OBJECT_CREATE_PARAMETERS Params,
			     IN GLOBAL_HANDLE Handle,
			     OUT PFILE_OBJECT *pFileObject)
{
    assert(Params != NULL);
    assert(Handle != 0);
    assert(pFileObject != NULL);
    assert(!IopGetFileObject(Handle));
    IopAllocateObject(FileObject, FILE_OBJECT);
    FileObject->DeviceObject = DeviceObject;
    if (DeviceObject) {
	ObReferenceObject(DeviceObject);
    }
    UNICODE_STRING FileName = {0};
    if (Params->FileNameOffset) {
	RET_ERR_EX(RtlpUtf8ToUnicodeString(RtlGetProcessHeap(),
					   (PCHAR)(&IoPacket->Request) + Params->FileNameOffset,
					   &FileName),
		   IopFreePool(FileObject));
    }
    ObInitializeObject(FileObject, CLIENT_OBJECT_FILE, FILE_OBJECT);
    FileObject->Header.GlobalHandle = Handle;
    FileObject->ReadAccess =
	(Params->DesiredAccess & (FILE_READ_DATA | FILE_EXECUTE)) != 0;
    FileObject->WriteAccess =
	(Params->DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;
    FileObject->DeleteAccess = (Params->DesiredAccess & DELETE) != 0;
    FileObject->SharedRead = Params->SharedRead;
    FileObject->SharedWrite = Params->SharedWrite;
    FileObject->SharedDelete = Params->SharedDelete;
    FileObject->Flags = Params->Flags;
    FileObject->FileName = FileName;
    if (Params->RelatedFileObject) {
	FileObject->RelatedFileObject = IopGetFileObject(Params->RelatedFileObject);
	if (!FileObject->RelatedFileObject) {
	    if (DeviceObject) {
		ObDereferenceObject(DeviceObject);
	    }
	    if (FileName.Buffer) {
		IopFreePool(FileName.Buffer);
	    }
	    IopFreePool(FileObject);
	    return STATUS_INVALID_HANDLE;
	}
	ObReferenceObject(FileObject->RelatedFileObject);
    }
    InsertTailList(&IopFileObjectList, &FileObject->Private.Link);
    *pFileObject = FileObject;
    return STATUS_SUCCESS;
}

VOID IopDeleteFileObject(IN PFILE_OBJECT FileObject)
{
    DbgTrace("Deleting client-side file object %p (device object %p)\n",
	     FileObject, FileObject->DeviceObject);
    assert(FileObject != NULL);
    assert(!FileObject->Header.GlobalHandle);
    assert(!FileObject->Header.RefCount);
    assert(FileObject->Private.Link.Flink != NULL);
    assert(FileObject->Private.Link.Blink != NULL);
    assert(ListHasEntry(&IopFileObjectList, &FileObject->Private.Link));
    RemoveEntryList(&FileObject->Private.Link);
    if (FileObject->DeviceObject) {
	ObDereferenceObject(FileObject->DeviceObject);
    }
    if (FileObject->FileName.Buffer) {
	IopFreePool(FileObject->FileName.Buffer);
    }
    if (FileObject->RelatedFileObject) {
	ObDereferenceObject(FileObject->RelatedFileObject);
    }
#if DBG
    RtlZeroMemory(FileObject, sizeof(FILE_OBJECT));
#endif
    IopFreePool(FileObject);
}

/*
 * Register the file system device object to the NT Executive.
 *
 * This routine must be called at PASSIVE_LEVEL.
 */
NTAPI NTSTATUS IoRegisterFileSystem(IN PDEVICE_OBJECT DeviceObject)
{
    PAGED_CODE();
    GLOBAL_HANDLE Handle = IopGetDeviceHandle(DeviceObject);
    if (Handle == 0) {
	return STATUS_INVALID_PARAMETER;
    }
    return WdmRegisterFileSystem(Handle);
}

/*
 * A stream file object is a special file object used by the cache manager to
 * allow the client driver to perform cached IO on a device object using the
 * cache manager API. Drivers wishing to perform cached IO on a device object
 * create a stream file object from the device object, and invoke the necessary
 * cache manager API against this stream file object. A stream file object is
 * strictly local and does not have a server-side object.
 *
 * This routine must be called at PASSIVE_LEVEL.
 */
NTAPI PFILE_OBJECT IoCreateStreamFileObject(IN PDEVICE_OBJECT DeviceObject)
{
    PAGED_CODE();
    if (!DeviceObject) {
	return NULL;
    }
    PFILE_OBJECT FileObject = RtlAllocateHeap(RtlGetProcessHeap(),
					      HEAP_ZERO_MEMORY,
					      sizeof(FILE_OBJECT));
    if (!FileObject) {
	return NULL;
    }
    ObInitializeObject(FileObject, CLIENT_OBJECT_FILE, FILE_OBJECT);
    FileObject->DeviceObject = DeviceObject;
    ObReferenceObject(DeviceObject);
    FileObject->Flags = FO_STREAM_FILE;
    InsertTailList(&IopFileObjectList, &FileObject->Private.Link);
    return FileObject;
}
