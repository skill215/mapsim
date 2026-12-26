// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Process-local read-only resource queries for the pinned QEMU on legacy Linux amd64.
// SPDX-AI-Date: 2026-12-26

#define _GNU_SOURCE
#include <errno.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__linux__) || !defined(__x86_64__) || defined(__ILP32__)
#error Requires native Linux x86-64
#endif

_Static_assert(sizeof(struct rlimit64) == 16, "unexpected rlimit ABI");

// Always ask the kernel for this process's real limits. Never set a limit.
// Only an absent prlimit64 syscall permits the older x86-64 kernel interface.
int getrlimit64(__rlimit_resource_t resource, struct rlimit64 *limits)
{
    int saved = errno;
    long rc = syscall(SYS_prlimit64, 0, resource, NULL, limits);
    if (rc == -1 && errno == ENOSYS) {
        errno = saved;
        rc = syscall(SYS_getrlimit, resource, limits);
    }
    return (int)rc;
}
