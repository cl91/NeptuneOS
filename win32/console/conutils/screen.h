/*
 * PROJECT:     ReactOS Console Utilities Library
 * LICENSE:     GPL-2.0+ (https://spdx.org/licenses/GPL-2.0+)
 * PURPOSE:     Console/terminal screen management.
 * COPYRIGHT:   Copyright 2017-2018 ReactOS Team
 *              Copyright 2017-2018 Hermes Belusca-Maito
 */

/**
 * @file    screen.h
 * @ingroup ConUtils
 *
 * @brief   Console/terminal screen management.
 **/

#ifndef __SCREEN_H__
#define __SCREEN_H__

#pragma once

#include <windef.h>
#include <winbase.h>
#include <wincon.h>
#include "stream.h"

typedef struct _CON_SCREEN {
    PCON_STREAM Stream; // Out
    CONSOLE_SCREEN_BUFFER_INFO BufferInfo;
    CONSOLE_CURSOR_INFO CursorInfo;
} CON_SCREEN, *PCON_SCREEN;

#define INIT_CON_SCREEN(pStream)    {(pStream)} /* {(pStream), {{}}, {{}}} */

#define InitializeConScreen(pScreen, pStream)                     \
    do {                                                          \
	(pScreen)->Stream = (pStream);                            \
	RtlZeroMemory(&(pScreen)->csbi, sizeof((pScreen)->csbi)); \
	RtlZeroMemory(&(pScreen)->cci, sizeof((pScreen)->cci));   \
    } while (0)

BOOL ConGetScreenInfo(IN PCON_SCREEN Screen, OUT PCONSOLE_SCREEN_BUFFER_INFO BufferInfo);

VOID ConClearScreen(IN PCON_SCREEN Screen);

#endif /* __SCREEN_H__ */

/* EOF */
