#pragma once

#include <nt.h>

typedef enum _INI_ENTRY_TYPE {
    IniEntryTypeSection,
    IniEntryTypeKeyValue
} INI_ENTRY_TYPE;

/*
 * A parsed INI section or key/value line. All buffers are slices of the input
 * data and are not NUL-terminated. For key/value entries, Section is NULL if
 * the key appeared before the first section header.
 */
typedef struct _INI_ENTRY {
    INI_ENTRY_TYPE Type;
    PCSTR Section;
    ULONG SectionLength;
    PCSTR Key;
    ULONG KeyLength;
    PCSTR Value;
    ULONG ValueLength;
} INI_ENTRY, *PINI_ENTRY;

typedef NTSTATUS (*PINI_ENTRY_CALLBACK)(IN PINI_ENTRY Entry, IN PVOID Context);

/*
 * Parse an INI buffer and invoke Callback for each section and key/value entry.
 * Surrounding horizontal whitespace and one matching pair of quotes around a
 * value are removed. Callback errors stop parsing and are returned directly.
 */
NTSTATUS SmParseIni(IN PCSTR Data, IN ULONG Length,
		    IN PINI_ENTRY_CALLBACK Callback, IN PVOID Context);
PCSTR SmIniSkipSpace(IN PCSTR Cursor, IN PCSTR End);
PCSTR SmIniTrimSpace(IN PCSTR Start, IN PCSTR End);
BOOLEAN SmIniEquals(IN PCSTR Buffer, IN ULONG Length, IN PCSTR Literal);
BOOLEAN SmIniStartsWith(IN PCSTR Buffer, IN ULONG Length, IN PCSTR Prefix);
VOID SmIniUnquote(IN OUT PCSTR *pStart, IN OUT PCSTR *pEnd);
