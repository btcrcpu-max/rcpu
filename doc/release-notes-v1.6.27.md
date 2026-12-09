# RCPU Core v1.6.27

## Windows build fix

v1.6.26 failed the Windows release build because
`src/util/fs_helpers.cpp` used `CreateFileW`, `_open_osfhandle` and `_fdopen`
without including `windows.h`, `io.h` and `fcntl.h` on WIN32. The platform
includes are now explicit; Linux behavior is unchanged.

This is the first release that includes v1.6.26's secure `OpenFileForWrite`
(`O_CREAT|O_EXCL|O_NOFOLLOW` on POSIX, `CREATE_NEW` on Windows), the
`dumpwallet` fd-based writer, the fee-accumulation overflow test and the
multi-input / mixed-balance / dry-run CT sweep test.

No consensus rule or activation height changes.
