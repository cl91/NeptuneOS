#include "ini.h"
#include <string.h>

PCSTR SmIniSkipSpace(IN PCSTR Cursor, IN PCSTR End)
{
    while (Cursor < End && (*Cursor == ' ' || *Cursor == '\t')) {
	Cursor++;
    }
    return Cursor;
}

PCSTR SmIniTrimSpace(IN PCSTR Start, IN PCSTR End)
{
    while (End > Start && (End[-1] == ' ' || End[-1] == '\t')) {
	End--;
    }
    return End;
}

BOOLEAN SmIniEquals(IN PCSTR Buffer, IN ULONG Length, IN PCSTR Literal)
{
    ULONG LiteralLength = (ULONG)strlen(Literal);
    return Length == LiteralLength && _strnicmp(Buffer, Literal, Length) == 0;
}

BOOLEAN SmIniStartsWith(IN PCSTR Buffer, IN ULONG Length, IN PCSTR Prefix)
{
    ULONG PrefixLength = (ULONG)strlen(Prefix);
    return Length >= PrefixLength && _strnicmp(Buffer, Prefix, PrefixLength) == 0;
}

VOID SmIniUnquote(IN OUT PCSTR *pStart, IN OUT PCSTR *pEnd)
{
    PCSTR Start = *pStart;
    PCSTR End = *pEnd;
    if (End - Start >= 2 && (*Start == '"' || *Start == '\'') &&
	End[-1] == *Start) {
	*pStart = Start + 1;
	*pEnd = End - 1;
    }
}

NTSTATUS SmParseIni(IN PCSTR Data, IN ULONG Length,
		    IN PINI_ENTRY_CALLBACK Callback, IN PVOID Context)
{
    if (!Callback || !Data) {
	return STATUS_INVALID_PARAMETER;
    }

    PCSTR Cursor = Data;
    PCSTR End = Data + Length;
    PCSTR Section = NULL;
    ULONG SectionLength = 0;

    /* Accept a UTF-8 BOM, but otherwise parse the file using the ANSI code page. */
    if (Length >= 3 && (UCHAR)Cursor[0] == 0xef && (UCHAR)Cursor[1] == 0xbb &&
	(UCHAR)Cursor[2] == 0xbf) {
	Cursor += 3;
    }

    while (Cursor < End) {
	PCSTR LineStart = Cursor;
	PCSTR LineEnd;
	PCSTR Start;

	while (Cursor < End && *Cursor != '\r' && *Cursor != '\n') {
	    Cursor++;
	}
	LineEnd = Cursor;
	if (Cursor < End && *Cursor == '\r') {
	    Cursor++;
	}
	if (Cursor < End && *Cursor == '\n') {
	    Cursor++;
	}

	Start = SmIniSkipSpace(LineStart, LineEnd);
	LineEnd = SmIniTrimSpace(Start, LineEnd);
	if (Start == LineEnd || *Start == ';' || *Start == '#') {
	    continue;
	}

	if (*Start == '[') {
	    PCSTR CloseBracket = Start + 1;
	    while (CloseBracket < LineEnd && *CloseBracket != ']') {
		CloseBracket++;
	    }
	    if (CloseBracket == LineEnd ||
		SmIniSkipSpace(CloseBracket + 1, LineEnd) != LineEnd) {
		return STATUS_INVALID_PARAMETER;
	    }

	    PCSTR SectionStart = SmIniSkipSpace(Start + 1, CloseBracket);
	    PCSTR SectionEnd = SmIniTrimSpace(SectionStart, CloseBracket);
	    if (SectionStart == SectionEnd) {
		return STATUS_INVALID_PARAMETER;
	    }
	    Section = SectionStart;
	    SectionLength = (ULONG)(SectionEnd - SectionStart);

	    INI_ENTRY Entry = {
		.Type = IniEntryTypeSection,
		.Section = Section,
		.SectionLength = SectionLength
	    };
	    NTSTATUS Status = Callback(&Entry, Context);
	    if (!NT_SUCCESS(Status)) {
		return Status;
	    }
	    continue;
	}

	PCSTR Equals = Start;
	while (Equals < LineEnd && *Equals != '=') {
	    Equals++;
	}
	if (Equals == LineEnd) {
	    return STATUS_INVALID_PARAMETER;
	}

	PCSTR KeyStart = Start;
	PCSTR KeyEnd = SmIniTrimSpace(KeyStart, Equals);
	if (KeyStart == KeyEnd) {
	    return STATUS_INVALID_PARAMETER;
	}
	PCSTR ValueStart = SmIniSkipSpace(Equals + 1, LineEnd);
	PCSTR ValueEnd = SmIniTrimSpace(ValueStart, LineEnd);
	SmIniUnquote(&ValueStart, &ValueEnd);

	INI_ENTRY Entry = {
	    .Type = IniEntryTypeKeyValue,
	    .Section = Section,
	    .SectionLength = SectionLength,
	    .Key = KeyStart,
	    .KeyLength = (ULONG)(KeyEnd - KeyStart),
	    .Value = ValueStart,
	    .ValueLength = (ULONG)(ValueEnd - ValueStart)
	};
	NTSTATUS Status = Callback(&Entry, Context);
	if (!NT_SUCCESS(Status)) {
	    return Status;
	}
    }

    return STATUS_SUCCESS;
}
