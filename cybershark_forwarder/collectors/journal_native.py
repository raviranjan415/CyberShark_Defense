"""Read systemd journal through its native API. No external executable or shell."""
import ctypes as C


def read_journal(cursor, limit):
    library = "libsystemd.so.0"
    if not library:
        raise RuntimeError("libsystemd is unavailable")
    lib = C.CDLL(library)
    libc = C.CDLL(None)
    libc.free.argtypes = [C.c_void_p]
    libc.free.restype = None

    def fn(name, args, result=C.c_int):
        f = getattr(lib, name)
        f.argtypes, f.restype = args, result
        return f

    def check(result):
        if result < 0:
            raise OSError(-result, "systemd journal API failed")
        return result

    ptr = C.c_void_p
    journal = ptr()
    open_journal = fn("sd_journal_open", [C.POINTER(ptr), C.c_int])
    close = fn("sd_journal_close", [ptr], None)
    next_entry = fn("sd_journal_next", [ptr])
    seek_head = fn("sd_journal_seek_head", [ptr])
    seek_cursor = fn("sd_journal_seek_cursor", [ptr, C.c_char_p])
    test_cursor = fn("sd_journal_test_cursor", [ptr, C.c_char_p])
    get_cursor = fn("sd_journal_get_cursor", [ptr, C.POINTER(ptr)])
    get_time = fn("sd_journal_get_realtime_usec", [ptr, C.POINTER(C.c_uint64)])
    get_data = fn("sd_journal_get_data", [ptr, C.c_char_p, C.POINTER(ptr), C.POINTER(C.c_size_t)])
    set_threshold = fn("sd_journal_set_data_threshold", [ptr, C.c_size_t])
    check(open_journal(C.byref(journal), 1))  # SD_JOURNAL_LOCAL_ONLY
    try:
        check(set_threshold(journal, 0))  # preserve complete message; bound separately below
        if cursor:
            token = cursor.encode()
            check(seek_cursor(journal, token))
            if not check(next_entry(journal)) or not check(test_cursor(journal, token)):
                raise RuntimeError("Saved journal cursor no longer retained. Investigate retention gap before resetting it.")
        else:
            check(seek_head(journal))

        entries = []
        for _ in range(limit):
            if not check(next_entry(journal)):
                break
            cur = ptr()
            check(get_cursor(journal, C.byref(cur)))
            try:
                cursor_string = C.string_at(cur).decode()
            finally:
                libc.free(cur)
            stamp = C.c_uint64()
            check(get_time(journal, C.byref(stamp)))
            item = {"__CURSOR": cursor_string, "__REALTIME_TIMESTAMP": stamp.value}
            for field in ("MESSAGE", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER", "PRIORITY"):
                data, size = ptr(), C.c_size_t()
                result = get_data(journal, field.encode(), C.byref(data), C.byref(size))
                if result == -2:  # field is absent
                    continue
                check(result)
                if size.value > 1024 * 1024:
                    raise RuntimeError("Journal record exceeds 1 MiB; inspect source")
                item[field] = C.string_at(data, size.value).partition(b"=")[2].decode("utf-8", "replace")
            entries.append(item)
        return entries
    finally:
        close(journal)
