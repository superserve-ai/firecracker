# Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests that the seccomp filters don't let denied syscalls through."""

import json
import os
import platform
import signal
from pathlib import Path

import pytest

from framework import utils
from host_tools.cargo_build import gcc_compile

ARCH = platform.machine()


def _get_basic_syscall_list():
    """Return the JSON list of syscalls that the demo jailer needs."""
    sys_list = [
        "rt_sigprocmask",
        "rt_sigaction",
        "execve",
        "mmap",
        "mprotect",
        "set_tid_address",
        "read",
        "close",
        "brk",
        "sched_getaffinity",
        "sigaltstack",
        "munmap",
        "exit_group",
    ]
    if ARCH == "x86_64":
        sys_list += [
            "arch_prctl",
            "readlink",
            "open",
            "poll",
        ]
    elif ARCH == "aarch64":
        sys_list += ["ppoll"]

    return sys_list


@pytest.mark.skipif(ARCH != "x86_64", reason="Checks the x86_64 VMM ioctl policy")
def test_vmm_uffd_ioctl_requests_match_linux_headers(tmp_path):
    """Match the VMM's UFFD request arguments to the Linux UAPI."""
    source = tmp_path / "uffd_ioctl_requests.c"
    binary = tmp_path / "uffd_ioctl_requests"
    source.write_text(
        """
#include <sys/ioctl.h>
#include <linux/userfaultfd.h>
#include <stdio.h>

int main(void) {
    printf("%lu %lu\\n", (unsigned long)UFFDIO_COPY,
           (unsigned long)UFFDIO_UNREGISTER);
    return 0;
}
""",
        encoding="ascii",
    )
    gcc_compile(source, binary)
    values = utils.check_output([str(binary)], shell=False).stdout.split()
    assert len(values) == 2
    requests = dict(zip(("UFFDIO_COPY", "UFFDIO_UNREGISTER"), map(int, values)))
    policy_path = (
        Path(__file__).resolve().parents[3]
        / "resources/seccomp/x86_64-unknown-linux-musl.json"
    )
    policy = json.loads(policy_path.read_text(encoding="ascii"))
    for name, request in requests.items():
        rules = [
            rule
            for rule in policy["vmm"]["filter"]
            if rule["syscall"] == "ioctl"
            and any(arg.get("comment") == name for arg in rule.get("args", []))
        ]
        assert len(rules) == 1, f"Expected one VMM rule for {name}"
        assert rules[0]["args"] == [
            {"index": 1, "type": "dword", "op": "eq", "val": request, "comment": name}
        ]


@pytest.mark.skipif(ARCH != "x86_64", reason="Checks the x86_64 VMM openat policy")
def test_vmm_openat_readonly_cloexec(tmp_path, seccompiler):
    """Allow the measured libc read, without permitting writes or other dirfds."""
    source = tmp_path / "openat_policy.c"
    binary = tmp_path / "openat_policy"
    source.write_text(
        r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc == 1) {
        printf("%u %u\n", (uint32_t)AT_FDCWD, O_RDONLY | O_CLOEXEC);
        return 0;
    }
    if (argc != 3) return 1;
    int mode = atoi(argv[2]);
    int dirfd = mode == 1 ? 0 : AT_FDCWD;
    int flags = O_RDONLY | O_CLOEXEC;
    if (mode == 2) flags = O_WRONLY | O_CLOEXEC;
    if (mode == 3) flags |= O_CREAT;
    if (mode == 4) flags = O_RDONLY;
    if (mode == 5) flags |= O_DIRECTORY;
    int input = open(argv[1], O_RDONLY);
    struct stat st;
    if (input < 0 || fstat(input, &st) || st.st_size <= 0 ||
        st.st_size % sizeof(struct sock_filter) != 0 ||
        st.st_size / sizeof(struct sock_filter) > UINT16_MAX) return 2;
    struct sock_filter *instructions = malloc(st.st_size);
    if (!instructions || read(input, instructions, st.st_size) != st.st_size ||
        close(input)) return 3;
    struct sock_fprog program = {
        .len = st.st_size / sizeof(struct sock_filter), .filter = instructions
    };
    struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) || prctl(PR_SET_DUMPABLE, 0) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program)) {
        perror("install VMM filter");
        return 4;
    }
    // An absolute path would ignore dirfd in the kernel: the filter must deny it.
    int fd = syscall(SYS_openat, dirfd, "/dev/null", flags, 0600);
    if (fd >= 0) syscall(SYS_close, fd);
    syscall(SYS_exit_group, fd < 0 ? 5 : 0);
    __builtin_unreachable();
}
""",
        encoding="ascii",
    )
    gcc_compile(source, binary)
    header_values = list(
        map(int, utils.check_output([str(binary)], shell=False).stdout.split())
    )
    policy_path = (
        Path(__file__).resolve().parents[3]
        / "resources/seccomp/x86_64-unknown-linux-musl.json"
    )
    policy = json.loads(policy_path.read_text(encoding="ascii"))
    rules = [rule for rule in policy["vmm"]["filter"] if rule["syscall"] == "openat"]
    assert len(rules) == 1
    assert [
        {key: arg[key] for key in ("index", "type", "op", "val")}
        for arg in rules[0]["args"]
    ] == [
        {"index": 0, "type": "dword", "op": "eq", "val": header_values[0]},
        {"index": 2, "type": "dword", "op": "eq", "val": header_values[1]},
    ]
    seccompiler.compile(policy, split_output=True)
    bpf = tmp_path / "vmm.bpf"
    outcome = utils.run_cmd([str(binary), str(bpf), "0"], shell=False)
    assert outcome.returncode == 0, outcome
    for mode in range(1, 6):
        outcome = utils.run_cmd([str(binary), str(bpf), str(mode)], shell=False)
        assert outcome.returncode == -signal.SIGSYS, f"Unexpected result for {mode}"


def test_seccomp_ls(bin_seccomp_paths, seccompiler):
    """
    Assert that the seccomp filter denies an unallowed syscall.
    """
    # pylint: disable=subprocess-run-check
    # The fixture pattern causes a pylint false positive for that rule.

    # Path to the `ls` binary, which attempts to execute the forbidden
    # `SYS_access`.
    ls_command_path = "/bin/ls"
    demo_jailer = bin_seccomp_paths["demo_jailer"]
    assert os.path.exists(demo_jailer)

    json_filter = {
        "main": {
            "default_action": "trap",
            "filter_action": "allow",
            "filter": [{"syscall": x} for x in _get_basic_syscall_list()],
        }
    }

    # Run seccompiler-bin.
    bpf_path = seccompiler.compile(json_filter)

    # Run the mini jailer.
    outcome = utils.run_cmd([demo_jailer, ls_command_path, bpf_path], shell=False)

    # The seccomp filters should send SIGSYS (31) to the binary. `ls` doesn't
    # handle it, so it will exit with error.
    assert outcome.returncode != 0


def test_advanced_seccomp(bin_seccomp_paths, seccompiler):
    """
    Test seccompiler-bin with `demo_jailer`.

    Test that the demo jailer (with advanced seccomp) allows the harmless demo
    binary, denies the malicious demo binary and that an empty allowlist
    denies everything.
    """
    # pylint: disable=subprocess-run-check
    # The fixture pattern causes a pylint false positive for that rule.

    demo_jailer = bin_seccomp_paths["demo_jailer"]
    demo_harmless = bin_seccomp_paths["demo_harmless"]
    demo_malicious = bin_seccomp_paths["demo_malicious"]

    assert os.path.exists(demo_jailer)
    assert os.path.exists(demo_harmless)
    assert os.path.exists(demo_malicious)

    json_filter = {
        "main": {
            "default_action": "trap",
            "filter_action": "allow",
            "filter": [
                *[{"syscall": x} for x in _get_basic_syscall_list()],
                {
                    "syscall": "write",
                    "args": [
                        {
                            "index": 0,
                            "type": "dword",
                            "op": "eq",
                            "val": 1,
                            "comment": "stdout fd",
                        },
                        {
                            "index": 2,
                            "type": "qword",
                            "op": "eq",
                            "val": 14,
                            "comment": "nr of bytes",
                        },
                    ],
                },
            ],
        }
    }

    # Run seccompiler-bin.
    bpf_path = seccompiler.compile(json_filter)

    # Run the mini jailer for harmless binary.
    outcome = utils.run_cmd([demo_jailer, demo_harmless, bpf_path], shell=False)

    # The demo harmless binary should have terminated gracefully.
    assert outcome.returncode == 0

    # Run the mini jailer for malicious binary.
    outcome = utils.run_cmd([demo_jailer, demo_malicious, bpf_path], shell=False)

    # The demo malicious binary should have received `SIGSYS`.
    assert outcome.returncode == -31

    # Run seccompiler-bin with `--basic` flag.
    bpf_path = seccompiler.compile(json_filter, basic=True)

    # Run the mini jailer for malicious binary.
    outcome = utils.run_cmd([demo_jailer, demo_malicious, bpf_path], shell=False)

    # The malicious binary also terminates gracefully, since the --basic option
    # disables all argument checks.
    assert outcome.returncode == 0

    # Run the mini jailer with an empty allowlist. It should trap on any
    # syscall.
    json_filter = {
        "main": {"default_action": "trap", "filter_action": "allow", "filter": []}
    }

    # Run seccompiler-bin.
    bpf_path = seccompiler.compile(json_filter)

    outcome = utils.run_cmd([demo_jailer, demo_harmless, bpf_path], shell=False)

    # The demo binary should have received `SIGSYS`.
    assert outcome.returncode == -31


def test_no_seccomp(uvm_plain):
    """
    Test that Firecracker --no-seccomp installs no filter.
    """
    test_microvm = uvm_plain
    test_microvm.jailer.extra_args.update({"no-seccomp": None})
    test_microvm.spawn()
    test_microvm.basic_config()
    test_microvm.start()
    utils.assert_seccomp_level(test_microvm.firecracker_pid, "0")


def test_default_seccomp_level(uvm_plain):
    """
    Test that Firecracker installs a seccomp filter by default.
    """
    test_microvm = uvm_plain
    test_microvm.spawn()
    test_microvm.basic_config()
    test_microvm.start()
    utils.assert_seccomp_level(test_microvm.firecracker_pid, "2")


def test_seccomp_rust_panic(bin_seccomp_paths, seccompiler):
    """
    Test seccompiler-bin with `demo_panic`.

    Test that the Firecracker filters allow a Rust panic to run its
    course without triggering a seccomp violation.
    """
    # pylint: disable=subprocess-run-check
    # The fixture pattern causes a pylint false positive for that rule.

    demo_panic = bin_seccomp_paths["demo_panic"]
    assert os.path.exists(demo_panic)

    fc_filters = Path(f"../resources/seccomp/{ARCH}-unknown-linux-musl.json")
    fc_filters_data = json.loads(fc_filters.read_text(encoding="ascii"))
    filter_threads = list(fc_filters_data)

    bpf_path = seccompiler.compile(fc_filters_data)

    # Run the panic binary with all filters.
    for thread in filter_threads:
        code, _, _ = utils.run_cmd([demo_panic, str(bpf_path), thread], shell=False)
        # The demo panic binary should have terminated with SIGABRT
        # and not with a seccomp violation.
        # On a seccomp violation, the program exits with code -31 for
        # SIGSYS. Here, we make sure the program exits with -6, which
        # is for SIGABRT.
        assert (
            code == -6
        ), f"Panic binary failed with exit code {code} on {thread} filters."
