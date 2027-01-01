#include "../tests.h"

VOID TestObDirectoryObjectInsertPath()
{
	POBJECT_DIRECTORY Root = NULL;
	POBJECT_SYMBOLIC_LINK FileObject = NULL;
	POBJECT_SYMBOLIC_LINK InvalidLeaf = NULL;

	assert(NT_SUCCESS(ObCreateDirectoryEx(NULL, "\\ObInsertPathTest", 0, &Root)));
	assert(NT_SUCCESS(ObCreateSymbolicLink("TestTarget", NULL, &FileObject)));
	assert(NT_SUCCESS(ObInsertObject(Root, FileObject, "File", 0)));
	assert(NT_SUCCESS(ObCreateSymbolicLink("TestTarget", NULL, &InvalidLeaf)));

	assert(ObDirectoryObjectInsertPath(Root, InvalidLeaf, "File\\Leaf", ".",
					   TRUE) == STATUS_OBJECT_TYPE_MISMATCH);

	ObDereferenceObject(InvalidLeaf);
	ObRemoveObject(FileObject);
	ObDereferenceObject(FileObject);
	ObRemoveObject(Root);
	ObDereferenceObject(Root);
}
