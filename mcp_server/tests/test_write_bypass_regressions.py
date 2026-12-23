"""Spellings of write, execute and read options that the policy gate once let through."""

from __future__ import annotations

import os
import shlex

import pytest

from mcp_server.security import check_policy

REFUSED = [
    ("gdb", "-batch -command /tmp/x.gdb /bin/ls"),
    ("gdb", "-batch -comm /tmp/x.gdb /bin/ls"),
    ("gdb", "-batch -x=/tmp/x.gdb /bin/ls"),
    ("gdb", "-batch -init-command /tmp/x.gdb /bin/ls"),
    ("gdb", "-batch -init-command=/tmp/x.gdb /bin/ls"),
    ("tcpdump", "-r /tmp/a.pcap -nw /etc/cron.d/x"),
    ("tshark", "-r /tmp/a.pcap -qw /etc/cron.d/x"),
    ("tcpdump", "-zid -G 1 -w /tmp/x"),
    ("tcpdump", "-nzid -G 1 -w /tmp/x"),
    ("convert", "in.png png:/etc/cron.d/x"),
    ("convert", "in.png -write png:/etc/cron.d/x out.png"),
    ("convert", "in.png txt:/home/user/.bashrc"),
    ("openssl", "req -x509 -newkey rsa:2048 -nodes -out=/etc/cron.d/x"),
    ("openssl", "req -x509 -newkey rsa:2048 -nodes --out /etc/cron.d/x"),
    ("openssl", "req -x509 -newkey rsa:2048 -nodes -keyout=/etc/cron.d/x"),
    ("openssl", "s_client -connect 127.0.0.1:1 -sess_out /etc/cron.d/x"),
    ("openssl", "s_client -connect 127.0.0.1:1 -keylogfile /etc/cron.d/x"),
    ("gpg", "-ao /etc/cron.d/x --export"),
    ("curl", "--libcurl /etc/cron.d/x http://127.0.0.1"),
    ("curl", "--stderr /etc/cron.d/x http://127.0.0.1"),
    ("curl", "--etag-save /etc/cron.d/x http://127.0.0.1"),
    ("curl", "--hsts /etc/cron.d/x http://127.0.0.1"),
    ("curl", "--alt-svc /etc/cron.d/x http://127.0.0.1"),
    ("curl", "--unix-socket /var/run/docker.sock http://127.0.0.1/"),
    ("curl", "--unix=/var/run/docker.sock http://127.0.0.1/"),
    ("curl", "--abstract-unix-socket x http://127.0.0.1/"),
    ("curl", "--data-urlencode name@/etc/passwd http://127.0.0.1"),
    ("curl", "--data-urlencode=name@/etc/passwd http://127.0.0.1"),
    ("curl", "--data-urlencode @/etc/passwd http://127.0.0.1"),
    ("curl", "-d @/etc/passwd http://127.0.0.1"),
    ("ffuf", "-u http://127.0.0.1/FUZZ -w /dev/null -o /etc/cron.d/x"),
    ("hashcat", "-m 0 a.hash -o /etc/cron.d/x"),
    ("hashcat", "-m 0 a.hash --outfile /etc/cron.d/x"),
    ("nuclei", "-u http://127.0.0.1 -o /etc/cron.d/x"),
    ("httpx", "-u 127.0.0.1 -o /etc/cron.d/x"),
    ("hydra", "-l a -p b 127.0.0.1 ssh -o /etc/cron.d/x"),
    ("gobuster", "dir -u http://127.0.0.1 -w /dev/null -o /etc/cron.d/x"),
    ("john", "--pot=/etc/cron.d/x /tmp/h"),
    ("wpscan", "--url http://127.0.0.1 --output /etc/cron.d/x"),
    ("masscan", "127.0.0.1 -p80 --pcap /etc/cron.d/x"),
    ("yq", "-s .a f.yml"),
    ("yq", "-Ps .a f.yml"),
    ("yq", "--split-exp .a f.yml"),
    ("yq", "--split-exp=.a f.yml"),
    ("ldd", "/tmp/untrusted"),
    ("ldd", "./sample"),
]

ALLOWED = [
    ("gdb", '-batch -ex "info functions" /bin/ls'),
    ("gdb", "-batch -p 1"),
    ("tcpdump", "-r /tmp/a.pcap -n"),
    ("tcpdump", "-n -i lo -c 5 -w /tmp/x.pcap"),
    ("tshark", "-r /tmp/a.pcap -w /tmp/b.pcap"),
    ("convert", "in.png out.png"),
    ("convert", "in.png png:/tmp/out.png"),
    ("openssl", "req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k -out /tmp/c"),
    ("gpg", "-ao /tmp/x --export"),
    ("curl", "-d email=a@b.com http://127.0.0.1"),
    ("curl", '--data {"u":"a@b.com"} http://127.0.0.1'),
    ("curl", "--data-urlencode q=a@b http://127.0.0.1"),
    ("curl", "-d @- http://127.0.0.1"),
    ("curl", "-s -o /tmp/out http://127.0.0.1"),
    ("ffuf", "-u http://127.0.0.1/FUZZ -w /dev/null -o /tmp/out.json"),
    ("hashcat", "-m 0 a.hash -o /tmp/cracked"),
    ("yq", ".a f.yml"),
    ("yq", "-o json .a f.yml"),
    ("ldd", "/bin/ls"),
    ("ldd", "/usr/bin/env"),
]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setenv("CYBERSEC_MCP_ALLOW_EXTERNAL", "0")


@pytest.mark.parametrize(("tool", "args"), REFUSED)
def test_refused(tool, args):
    with pytest.raises(ValueError, match="Blocked by policy"):
        check_policy(tool, shlex.split(args), tool)


@pytest.mark.parametrize(("tool", "args"), ALLOWED)
def test_ordinary_use_still_passes(tool, args):
    check_policy(tool, shlex.split(args), tool)


def test_parent_step_after_symlink_is_resolved_from_the_link_target(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".config" / "autostart").mkdir(parents=True)
    (home / "Documents").mkdir()
    link = tmp_path / "link"
    os.symlink(home / "Documents", link)
    monkeypatch.setenv("HOME", str(home))
    with pytest.raises(ValueError, match="Blocked by policy"):
        check_policy("tee", [f"{link}/../.config/autostart/x"], "tee")
    check_policy("tee", [str(tmp_path / "out.txt")], "tee")


FOLLOWING_REDIRECTS = [
    "-L http://127.0.0.1/",
    "-sL http://127.0.0.1/",
    "--location http://127.0.0.1/",
    "--loc http://127.0.0.1/",
    "--location-trusted -u a:b http://127.0.0.1/",
    "-L --max-redirs 5 http://127.0.0.1/",
    "-L --max-redirs 0 --max-redirs 3 http://127.0.0.1/",
    "--max-redirs 0 http://127.0.0.1/ --next -L http://127.0.0.1/",
    "-L http://127.0.0.1/ -: --max-redirs 0 http://127.0.0.1/",
]


@pytest.mark.parametrize("args", FOLLOWING_REDIRECTS)
def test_curl_refuses_redirect_following_while_targets_are_restricted(args):
    with pytest.raises(ValueError, match="redirects"):
        check_policy("curl", shlex.split(args), "curl")


@pytest.mark.parametrize(
    "args",
    [
        "-L --max-redirs 0 http://127.0.0.1/",
        "-s http://127.0.0.1/",
        "-o /tmp/l.txt http://127.0.0.1/",
        "-d L http://127.0.0.1/",
    ],
)
def test_curl_without_followed_redirects_passes(args):
    check_policy("curl", shlex.split(args), "curl")


def test_several_curl_requests_without_redirects_pass():
    check_policy("curl", shlex.split("-s http://127.0.0.1/ --next -s http://127.0.0.1/"), "curl")


@pytest.mark.parametrize(
    "args",
    [
        "http://127.0.0.1/",
        "-qO- http://127.0.0.1/",
        "--max-redirect=5 http://127.0.0.1/",
        "--max-redirect=0 --max-redirect 3 http://127.0.0.1/",
        "-O--max-redirect=0 http://127.0.0.1/",
    ],
)
def test_wget_must_cap_redirects_while_targets_are_restricted(args):
    with pytest.raises(ValueError, match="redirects"):
        check_policy("wget", shlex.split(args), "wget")


@pytest.mark.parametrize(
    "args",
    ["--max-redirect=0 http://127.0.0.1/", "--max-red 0 -q http://127.0.0.1/", "--version", "-h"],
)
def test_wget_without_followed_redirects_passes(args):
    check_policy("wget", shlex.split(args), "wget")


def test_wget_may_follow_redirects_once_external_access_is_allowed(monkeypatch):
    monkeypatch.setenv("CYBERSEC_MCP_ALLOW_EXTERNAL", "1")
    check_policy("wget", ["http://127.0.0.1/"], "wget")


def test_curl_may_follow_redirects_once_external_access_is_allowed(monkeypatch):
    monkeypatch.setenv("CYBERSEC_MCP_ALLOW_EXTERNAL", "1")
    check_policy("curl", shlex.split("-L http://127.0.0.1/"), "curl")
