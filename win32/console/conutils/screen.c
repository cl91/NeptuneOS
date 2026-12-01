/*
 * PROJECT:     ReactOS Console Utilities Library
 * LICENSE:     GPL-2.0+ (https://spdx.org/licenses/GPL-2.0+)
 * PURPOSE:     Console/terminal screen management.
 * COPYRIGHT:   Copyright 2017-2018 ReactOS Team
 *              Copyright 2017-2018 Hermes Belusca-Maito
 */

/**
 * @file    screen.c
 * @ingroup ConUtils
 *
 * @brief   Console/terminal screen management.
 **/

#include <windef.h>
#include <winbase.h>
#include <wincon.h> // Console APIs (only if kernel32 support included)
#include <strsafe.h>

#include "conutils.h"
#include "stream.h"
#include "screen.h"

BOOL ConGetScreenInfo(IN PCON_SCREEN Screen, OUT PCONSOLE_SCREEN_BUFFER_INFO BufferInfo)
{
    BOOL Success;
    HANDLE hOutput;

    /* Parameters validation */
    if (!Screen || !BufferInfo)
	return FALSE;

    hOutput = ConStreamGetOSHandle(Screen->Stream);

    /* Screen handle must be of TTY type (console or TTY) */
    if (!IsTTYHandle(hOutput))
	return FALSE;

    /* Update cached screen information */
    if (IsConsoleHandle(hOutput)) {
	Success = GetConsoleScreenBufferInfo(hOutput, &Screen->BufferInfo);
    } else {
	hOutput = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
			      FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0,
			      NULL);

	Success = IsConsoleHandle(hOutput) &&
		  GetConsoleScreenBufferInfo(hOutput, &Screen->BufferInfo);

	CloseHandle(hOutput);
    }

    if (Success) {
	/* Return it to the caller */
	*BufferInfo = Screen->BufferInfo;
    }

    return Success;
}

// For real consoles, erase everything, otherwise (TTY) erase just the "screen".
// FIXME: Or we can add a BOOL flag?
VOID ConClearScreen(IN PCON_SCREEN Screen)
{
    /* Parameters validation */
    if (!Screen)
	return;

    HANDLE hOutput = ConStreamGetOSHandle(Screen->Stream);

    if (IsConsoleHandle(hOutput)) {
	CONSOLE_SCREEN_BUFFER_INFO BufferInfo;
	COORD CoordPos;
	DWORD dwWritten;

	GetConsoleScreenBufferInfo(hOutput, &BufferInfo);

	CoordPos.X = 0;
	CoordPos.Y = 0;
	FillConsoleOutputAttribute(hOutput, BufferInfo.wAttributes,
				   BufferInfo.dwSize.X * BufferInfo.dwSize.Y, CoordPos,
				   &dwWritten);
	FillConsoleOutputCharacterW(hOutput, L' ',
				    BufferInfo.dwSize.X * BufferInfo.dwSize.Y, CoordPos,
				    &dwWritten);
	SetConsoleCursorPosition(hOutput, CoordPos);
    } else if (IsTTYHandle(hOutput)) {
	/* Clear the full screen and move the cursor to (0,0) */
	ConPuts(Screen->Stream, L"\x1B[2J\x1B[1;1H");
    } else {
	/* Issue a Form-Feed control */
	WCHAR Ch = L'\f';
	ConStreamWrite(Screen->Stream, &Ch, 1);
    }
}

/* EOF */
