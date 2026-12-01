project(cmd C)

list(APPEND SOURCE
    alias.c
    assoc.c
    batch.c
    beep.c
    call.c
    choice.c
    cls.c
    cmd.c
    cmddbg.c
    cmdinput.c
    cmdtable.c
    color.c
    console.c
    copy.c
    ctty.c
    date.c
    del.c
    delay.c
    dir.c
    dirstack.c
    echo.c
    error.c
    filecomp.c
    for.c
    free.c
    goto.c
    history.c
    if.c
    internal.c
    locale.c
    memory.c
    misc.c
    mklink.c
    move.c
    msgbox.c
    parser.c
    path.c
    pause.c
    prompt.c
    redir.c
    ren.c
    screen.c
    set.c
    setlocal.c
    shift.c
    start.c
    strtoclr.c
    time.c
    timer.c
    title.c
    trace.c
    type.c
    ucrt.c
    ver.c
    verify.c
    vol.c
    where.c
    window.c
    precomp.h)

add_rc_deps(cmd.rc ${CMAKE_CURRENT_SOURCE_DIR}/res/terminal.ico)
add_executable(cmd ${SOURCE} cmd.rc)
set_module_type(cmd win32cui UNICODE NTAPI ENTRYPOINT CmdMain)
target_link_libraries(cmd conutils)
