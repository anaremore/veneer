# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt
import hashlib
import json
import posixpath
import random
import time
from email.utils import formatdate
from http.client import responses
from typing import Any
from urllib import parse

from twisted.internet import error, reactor
from twisted.internet.defer import CancelledError, inlineCallbacks
from twisted.logger import Logger
from twisted.python import failure
from twisted.web.iweb import UNKNOWN_LENGTH

from cowrie.core.artifact import Artifact
from cowrie.core.config import CowrieConfig
from cowrie.core.download import (
    BlockedAddress,
    UnreachableAddress,
    capture_download,
    collect_body,
    fetch,
    outbound_allowed,
    probe_status_cache,
    outbound_rate_limiter,
    report_download_failure,
)
from cowrie.core.network import (
    DownloadLimitExceeded,
    abort_body,
    resolve_allowed,
)
from cowrie.core.node_profile import node_hostname, node_internal_ip
from cowrie.shell.command import HoneyPotCommand

commands = {}

curl_rate_limiter = outbound_rate_limiter("curl")

CURL_HELP = """Usage: curl [options...] <url>
Options: (H) means HTTP/HTTPS only, (F) means FTP only
     --anyauth       Pick "any" authentication method (H)
 -a, --append        Append to target file when uploading (F/SFTP)
     --basic         Use HTTP Basic Authentication (H)
     --cacert FILE   CA certificate to verify peer against (SSL)
     --capath DIR    CA directory to verify peer against (SSL)
 -E, --cert CERT[:PASSWD] Client certificate file and password (SSL)
     --cert-type TYPE Certificate file type (DER/PEM/ENG) (SSL)
     --ciphers LIST  SSL ciphers to use (SSL)
     --compressed    Request compressed response (using deflate or gzip)
 -K, --config FILE   Specify which config file to read
     --connect-timeout SECONDS  Maximum time allowed for connection
 -C, --continue-at OFFSET  Resumed transfer offset
 -b, --cookie STRING/FILE  String or file to read cookies from (H)
 -c, --cookie-jar FILE  Write cookies to this file after operation (H)
     --create-dirs   Create necessary local directory hierarchy
     --crlf          Convert LF to CRLF in upload
     --crlfile FILE  Get a CRL list in PEM format from the given file
 -d, --data DATA     HTTP POST data (H)
     --data-ascii DATA  HTTP POST ASCII data (H)
     --data-binary DATA  HTTP POST binary data (H)
     --data-urlencode DATA  HTTP POST data url encoded (H)
     --delegation STRING GSS-API delegation permission
     --digest        Use HTTP Digest Authentication (H)
     --disable-eprt  Inhibit using EPRT or LPRT (F)
     --disable-epsv  Inhibit using EPSV (F)
 -D, --dump-header FILE  Write the headers to this file
     --egd-file FILE  EGD socket path for random data (SSL)
     --engine ENGINGE  Crypto engine (SSL). "--engine list" for list
 -f, --fail          Fail silently (no output at all) on HTTP errors (H)
 -F, --form CONTENT  Specify HTTP multipart POST data (H)
     --form-string STRING  Specify HTTP multipart POST data (H)
     --ftp-account DATA  Account data string (F)
     --ftp-alternative-to-user COMMAND  String to replace "USER [name]" (F)
     --ftp-create-dirs  Create the remote dirs if not present (F)
     --ftp-method [MULTICWD/NOCWD/SINGLECWD] Control CWD usage (F)
     --ftp-pasv      Use PASV/EPSV instead of PORT (F)
 -P, --ftp-port ADR  Use PORT with given address instead of PASV (F)
     --ftp-skip-pasv-ip Skip the IP address for PASV (F)
     --ftp-pret      Send PRET before PASV (for drftpd) (F)
     --ftp-ssl-ccc   Send CCC after authenticating (F)
     --ftp-ssl-ccc-mode ACTIVE/PASSIVE  Set CCC mode (F)
     --ftp-ssl-control Require SSL/TLS for ftp login, clear for transfer (F)
 -G, --get           Send the -d data with a HTTP GET (H)
 -g, --globoff       Disable URL sequences and ranges using {} and []
 -H, --header LINE   Custom header to pass to server (H)
 -I, --head          Show document info only
 -h, --help          This help text
     --hostpubmd5 MD5  Hex encoded MD5 string of the host public key. (SSH)
 -0, --http1.0       Use HTTP 1.0 (H)
     --ignore-content-length  Ignore the HTTP Content-Length header
 -i, --include       Include protocol headers in the output (H/F)
 -k, --insecure      Allow connections to SSL sites without certs (H)
     --interface INTERFACE  Specify network interface/address to use
 -4, --ipv4          Resolve name to IPv4 address
 -6, --ipv6          Resolve name to IPv6 address
 -j, --junk-session-cookies Ignore session cookies read from file (H)
     --keepalive-time SECONDS  Interval between keepalive probes
     --key KEY       Private key file name (SSL/SSH)
     --key-type TYPE Private key file type (DER/PEM/ENG) (SSL)
     --krb LEVEL     Enable Kerberos with specified security level (F)
     --libcurl FILE  Dump libcurl equivalent code of this command line
     --limit-rate RATE  Limit transfer speed to this rate
 -l, --list-only     List only names of an FTP directory (F)
     --local-port RANGE  Force use of these local port numbers
 -L, --location      Follow redirects (H)
     --location-trusted like --location and send auth to other hosts (H)
 -M, --manual        Display the full manual
     --mail-from FROM  Mail from this address
     --mail-rcpt TO  Mail to this receiver(s)
     --mail-auth AUTH  Originator address of the original email
     --max-filesize BYTES  Maximum file size to download (H/F)
     --max-redirs NUM  Maximum number of redirects allowed (H)
 -m, --max-time SECONDS  Maximum time allowed for the transfer
     --negotiate     Use HTTP Negotiate Authentication (H)
 -n, --netrc         Must read .netrc for user name and password
     --netrc-optional Use either .netrc or URL; overrides -n
     --netrc-file FILE  Set up the netrc filename to use
 -N, --no-buffer     Disable buffering of the output stream
     --no-keepalive  Disable keepalive use on the connection
     --no-sessionid  Disable SSL session-ID reusing (SSL)
     --noproxy       List of hosts which do not use proxy
     --ntlm          Use HTTP NTLM authentication (H)
 -o, --output FILE   Write output to <file> instead of stdout
     --pass PASS     Pass phrase for the private key (SSL/SSH)
     --post301       Do not switch to GET after following a 301 redirect (H)
     --post302       Do not switch to GET after following a 302 redirect (H)
     --post303       Do not switch to GET after following a 303 redirect (H)
 -#, --progress-bar  Display transfer progress as a progress bar
     --proto PROTOCOLS  Enable/disable specified protocols
     --proto-redir PROTOCOLS  Enable/disable specified protocols on redirect
 -x, --proxy [PROTOCOL://]HOST[:PORT] Use proxy on given port
     --proxy-anyauth Pick "any" proxy authentication method (H)
     --proxy-basic   Use Basic authentication on the proxy (H)
     --proxy-digest  Use Digest authentication on the proxy (H)
     --proxy-negotiate Use Negotiate authentication on the proxy (H)
     --proxy-ntlm    Use NTLM authentication on the proxy (H)
 -U, --proxy-user USER[:PASSWORD]  Proxy user and password
     --proxy1.0 HOST[:PORT]  Use HTTP/1.0 proxy on given port
 -p, --proxytunnel   Operate through a HTTP proxy tunnel (using CONNECT)
     --pubkey KEY    Public key file name (SSH)
 -Q, --quote CMD     Send command(s) to server before transfer (F/SFTP)
     --random-file FILE  File for reading random data from (SSL)
 -r, --range RANGE   Retrieve only the bytes within a range
     --raw           Do HTTP "raw", without any transfer decoding (H)
 -e, --referer       Referer URL (H)
 -J, --remote-header-name Use the header-provided filename (H)
 -O, --remote-name   Write output to a file named as the remote file
     --remote-name-all Use the remote file name for all URLs
 -R, --remote-time   Set the remote file's time on the local output
 -X, --request COMMAND  Specify request command to use
     --resolve HOST:PORT:ADDRESS  Force resolve of HOST:PORT to ADDRESS
     --retry NUM   Retry request NUM times if transient problems occur
     --retry-delay SECONDS When retrying, wait this many seconds between each
     --retry-max-time SECONDS  Retry only within this period
 -S, --show-error    Show error. With -s, make curl show errors when they occur
 -s, --silent        Silent mode. Don't output anything
     --socks4 HOST[:PORT]  SOCKS4 proxy on given host + port
     --socks4a HOST[:PORT]  SOCKS4a proxy on given host + port
     --socks5 HOST[:PORT]  SOCKS5 proxy on given host + port
     --socks5-hostname HOST[:PORT] SOCKS5 proxy, pass host name to proxy
     --socks5-gssapi-service NAME  SOCKS5 proxy service name for gssapi
     --socks5-gssapi-nec  Compatibility with NEC SOCKS5 server
 -Y, --speed-limit RATE  Stop transfers below speed-limit for 'speed-time' secs
 -y, --speed-time SECONDS  Time for trig speed-limit abort. Defaults to 30
     --ssl           Try SSL/TLS (FTP, IMAP, POP3, SMTP)
     --ssl-reqd      Require SSL/TLS (FTP, IMAP, POP3, SMTP)
 -2, --sslv2         Use SSLv2 (SSL)
 -3, --sslv3         Use SSLv3 (SSL)
     --ssl-allow-beast Allow security flaw to improve interop (SSL)
     --stderr FILE   Where to redirect stderr. - means stdout
     --tcp-nodelay   Use the TCP_NODELAY option
 -t, --telnet-option OPT=VAL  Set telnet option
     --tftp-blksize VALUE  Set TFTP BLKSIZE option (must be >512)
 -z, --time-cond TIME  Transfer based on a time condition
 -1, --tlsv1         Use TLSv1 (SSL)
     --trace FILE    Write a debug trace to the given file
     --trace-ascii FILE  Like --trace but without the hex output
     --trace-time    Add time stamps to trace/verbose output
     --tr-encoding   Request compressed transfer encoding (H)
 -T, --upload-file FILE  Transfer FILE to destination
     --url URL       URL to work with
 -B, --use-ascii     Use ASCII/text transfer
 -u, --user USER[:PASSWORD]  Server user and password
     --tlsuser USER  TLS username
     --tlspassword STRING TLS password
     --tlsauthtype STRING  TLS authentication type (default SRP)
 -A, --user-agent STRING  User-Agent to send to server (H)
 -v, --verbose       Make the operation more talkative
 -V, --version       Show version number and quit
 -w, --write-out FORMAT  What to output after completion
     --xattr        Store metadata in extended file attributes
 -q                 If used as the first parameter disables .curlrc
 """


CURL_SHORT_HELP = """Usage: curl [options...] <url>
 -d, --data <data>          HTTP POST data
 -f, --fail                 Fail silently (no output at all) on HTTP errors
 -h, --help <category>      Get help for commands
 -i, --include              Include protocol response headers in the output
 -o, --output <file>        Write to file instead of stdout
 -O, --remote-name          Write output to a file named as the remote file
 -s, --silent               Silent mode
 -T, --upload-file <file>   Transfer local FILE to destination
 -u, --user <user:password> Server user and password
 -A, --user-agent <name>    Send User-Agent <name> to server
 -v, --verbose              Make the operation more talkative
 -V, --version              Show version number and quit

This is not the full help, this menu is stripped into categories.
Use "--help category" to get an overview of all categories.
For all options use the manual or "--help all".
"""

LIBCURL_VERSION = (
    "libcurl/7.81.0 OpenSSL/3.0.2 zlib/1.2.11 brotli/1.0.9 zstd/1.4.8 "
    "libidn2/2.3.2 libpsl/0.21.0 (+libidn2/2.3.2) libssh/0.9.6/openssl/zlib "
    "nghttp2/1.43.0 librtmp/2.3 OpenLDAP/2.5.18"
)

CURL_VERSION = (
    f"curl 7.81.0 (x86_64-pc-linux-gnu) {LIBCURL_VERSION}\n"
    "Release-Date: 2022-01-05\n"
    "Protocols: dict file ftp ftps gopher gophers http https imap imaps ldap "
    "ldaps mqtt pop3 pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp \n"
    "Features: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 "
    "Kerberos Largefile libz NTLM NTLM_WB PSL SPNEGO SSL TLS-SRP UnixSockets zstd\n"
)

# Short options curl 7.81 knows; a trailing ":" marks one that takes a
# parameter. Anything not listed is "is unknown", as in real curl.
_SHORT_OPTS = (
    "aBfgGiIjJklLMnNOpqRsSvVZ#012346h"
    "A:b:c:C:d:D:e:E:F:H:K:m:o:P:Q:r:t:T:u:U:w:x:X:y:Y:z:"
)

# Long options curl 7.81 knows; a trailing "=" marks one that takes a
# parameter. Unhandled ones are accepted and ignored, so a valid option
# never trips "is unknown".
_LONG_OPTS = """
abstract-unix-socket= alt-svc= anyauth append aws-sigv4= basic cacert= capath=
cert= cert-status cert-type= ciphers= compressed compressed-ssh config=
connect-timeout= connect-to= continue-at= cookie= cookie-jar= create-dirs
create-file-mode= crlf crlfile= curves= data= data-ascii= data-binary=
data-raw= data-urlencode= delegation= digest disable disable-eprt disable-epsv
disallow-username-in-url dns-interface= dns-ipv4-addr= dns-ipv6-addr=
dns-servers= doh-cert-status doh-insecure doh-url= dump-header= egd-file=
engine= etag-compare= etag-save= expect100-timeout= fail fail-early
fail-with-body false-start form= form-string= get globoff
happy-eyeballs-timeout-ms= haproxy-protocol head header= help hostpubmd5=
hsts= http0.9 http1.0 http1.1 http2 http2-prior-knowledge http3
ignore-content-length include insecure interface= ipv4 ipv6 junk-session-cookies
keepalive-time= key= key-type= krb= libcurl= limit-rate= list-only local-port=
location location-trusted login-options= mail-auth= mail-from= mail-rcpt=
mail-rcpt-allowfails manual max-filesize= max-redirs= max-time= metalink
negotiate netrc netrc-file= netrc-optional next no-alpn no-buffer
no-keepalive no-npn no-progress-meter no-sessionid noproxy= ntlm ntlm-wb
oauth2-bearer= output= output-dir= parallel parallel-immediate parallel-max=
pass= path-as-is pinnedpubkey= post301 post302 post303 preproxy= progress-bar
proto= proto-default= proto-redir= proxy= proxy-anyauth proxy-basic
proxy-cacert= proxy-capath= proxy-cert= proxy-cert-type= proxy-ciphers=
proxy-crlfile= proxy-digest proxy-header= proxy-insecure proxy-key=
proxy-key-type= proxy-negotiate proxy-ntlm proxy-pass= proxy-pinnedpubkey=
proxy-service-name= proxy-ssl-allow-beast proxy-ssl-auto-client-cert
proxy-tls13-ciphers= proxy-tlsauthtype= proxy-tlspassword= proxy-tlsuser=
proxy-tlsv1 proxy-user= proxy1.0= proxytunnel pubkey= quote= random-file=
range= raw referer= remote-header-name remote-name remote-name-all remote-time
request= request-target= resolve= retry= retry-all-errors retry-connrefused
retry-delay= retry-max-time= sasl-authzid= sasl-ir service-name= show-error
silent socks4= socks4a= socks5= socks5-basic socks5-gssapi
socks5-gssapi-nec socks5-gssapi-service= socks5-hostname= speed-limit=
speed-time= ssl ssl-allow-beast ssl-auto-client-cert ssl-no-revoke ssl-reqd
ssl-revoke-best-effort sslv2 sslv3 stderr= styled-output suppress-connect-headers
tcp-fastopen tcp-nodelay telnet-option= tftp-blksize= tftp-no-options
time-cond= tls-max= tls13-ciphers= tlsauthtype= tlspassword= tlsuser= tlsv1
tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 tr-encoding trace= trace-ascii= trace-time
unix-socket= upload-file= url= use-ascii user= user-agent= verbose version
write-out= xattr
""".split()

# --write-out variables of curl 7.81, in the order --write-out %{json}
# lists them. The value is how each is printed; None marks a directive
# that prints nothing itself.
_WRITE_OUT_VARS: dict[str, str | None] = {
    "content_type": "str",
    "errormsg": "str",
    "exitcode": "long",
    "filename_effective": "str",
    "ftp_entry_path": "str",
    "http_code": "code",
    "http_connect": "code",
    "http_version": "str",
    "json": None,
    "local_ip": "str",
    "local_port": "long",
    "method": "str",
    "num_connects": "long",
    "num_headers": "long",
    "num_redirects": "long",
    "onerror": None,
    "proxy_ssl_verify_result": "long",
    "redirect_url": "str",
    "referer": "str",
    "remote_ip": "str",
    "remote_port": "long",
    "response_code": "code",
    "scheme": "str",
    "size_download": "long",
    "size_header": "long",
    "size_request": "long",
    "size_upload": "long",
    "speed_download": "long",
    "speed_upload": "long",
    "ssl_verify_result": "long",
    "stderr": None,
    "stdout": None,
    "time_appconnect": "time",
    "time_connect": "time",
    "time_namelookup": "time",
    "time_pretransfer": "time",
    "time_redirect": "time",
    "time_starttransfer": "time",
    "time_total": "time",
    "url": "str",
    "url_effective": "str",
    "urlnum": "long",
}

_HTTP_REDIRECTS = (301, 302, 303, 307, 308)

# The Server header each simulated local service sends, if any.
_LOCAL_SERVER_HEADERS = {
    8265: "Python/3.10 aiohttp/3.9.5",
    8888: "TornadoServer/6.4.1",
    2375: "Docker/26.1.4 (linux)",
}


def _write_out_value(kind: str, value: Any, as_json: bool) -> str:
    """One --write-out value as curl prints it; a value that is not
    available prints nothing, or null in %{json}."""
    if value is None:
        return "null" if as_json else ""
    if kind == "str":
        return json.dumps(value) if as_json else str(value)
    if kind == "time":
        micros = max(0, round(float(value) * 1_000_000))
        return f"{micros // 1_000_000}.{micros % 1_000_000:06d}"
    if kind == "code" and not as_json:
        return f"{int(value):03d}"
    return str(int(value))


def render_write_out(
    fmt: str, info: dict[str, Any], succeeded: bool
) -> list[tuple[int, str]]:
    """Expand a --write-out format the way curl 7.81's ourWriteOut() does.

    Returns (fd, text) pieces: %{stderr} and %{stdout} switch the stream,
    and an unknown variable warns on stderr.
    """
    pieces: list[tuple[int, str]] = []
    fd = 1
    i = 0
    n = len(fmt)
    while i < n:
        char = fmt[i]
        if char == "%" and i + 1 < n:
            nxt = fmt[i + 1]
            if nxt == "%":
                pieces.append((fd, "%"))
                i += 2
                continue
            if nxt != "{":
                pieces.append((fd, "%" + nxt))
                i += 2
                continue
            end = fmt.find("}", i)
            if end < 0:
                pieces.append((fd, "%{"))
                i += 2
                continue
            name = fmt[i + 2 : end]
            i = end + 1
            key = name.lower()
            if key not in _WRITE_OUT_VARS:
                pieces.append((2, f"curl: unknown --write-out variable: '{name}'\n"))
            elif key == "stdout":
                fd = 1
            elif key == "stderr":
                fd = 2
            elif key == "onerror":
                if succeeded:
                    break
            elif key == "json":
                fields = [
                    f'"{var}":{_write_out_value(kind, info.get(var), True)}'
                    for var, kind in _WRITE_OUT_VARS.items()
                    if kind is not None
                ]
                fields.append(f'"curl_version":{json.dumps(LIBCURL_VERSION)}')
                pieces.append((fd, "{" + ",".join(fields) + "}"))
            else:
                kind = _WRITE_OUT_VARS[key]
                assert kind is not None
                pieces.append((fd, _write_out_value(kind, info.get(key), False)))
            continue
        if char == "\\" and i + 1 < n:
            nxt = fmt[i + 1]
            pieces.append((fd, {"r": "\r", "n": "\n", "t": "\t"}.get(nxt, "\\" + nxt)))
            i += 2
            continue
        pieces.append((fd, char))
        i += 1
    return pieces


def _max5(count: int) -> str:
    """A byte count in five columns, as curl's progress meter shows it."""
    kib, mib, gib = 1024, 1024**2, 1024**3
    if count < 100000:
        return f"{count:5d}"
    if count < 10000 * kib:
        return f"{count // kib:4d}k"
    if count < 100 * mib:
        return f"{count // mib:2d}.{(count % mib) // (mib // 10)}M"
    if count < 10000 * mib:
        return f"{count // mib:4d}M"
    if count < 100 * gib:
        return f"{count // gib:2d}.{(count % gib) // (gib // 10)}G"
    return f"{count // gib:4d}G"


def _time2str(seconds: float) -> str:
    """A duration in eight columns, as curl's progress meter shows it."""
    secs = int(seconds)
    if secs <= 0:
        return "--:--:--"
    hours, rest = divmod(secs, 3600)
    if hours <= 99:
        return f"{hours:2d}:{rest // 60:02d}:{rest % 60:02d}"
    days, hours = divmod(hours, 24)
    if days <= 999:
        return f"{days:3d}d {hours:02d}h"
    return f"{days:7d}d"


def curl_warning(message: str) -> str:
    """A "Warning: " message wrapped at 79 columns like curl's warnf()."""
    prefix = "Warning: "
    width = 79 - len(prefix)
    text = message + "\n"
    out = []
    while text:
        if len(text) > width:
            cut = width - 1
            while cut and not text[cut].isspace():
                cut -= 1
            if cut == 0:
                cut = width - 1
            out.append(prefix + text[: cut + 1] + "\n")
            text = text[cut + 1 :]
        else:
            out.append(prefix + text)
            text = ""
    return "".join(out)


class Command_curl(HoneyPotCommand):
    """
    curl command
    """

    _log = Logger()

    limit_size: int = CowrieConfig.getint("honeypot", "download_limit_size", fallback=0)
    outfile: str | None = None  # outfile is the file saved inside the honeypot
    artifact: (
        Artifact  # artifact is the file saved for forensics in the real file system
    )
    currentlength: int = 0  # partial size during download
    totallength: int = 0  # total length
    silent: bool = False
    show_error: bool = False
    no_progress: bool = False
    progress_bar: bool = False
    head_request: bool = False
    follow_redirects: bool = False
    fail_on_error: bool = False
    include_headers: bool = False
    dump_header_stdout: bool = False
    write_out: str | None = None
    req_headers: list[str]
    url: bytes
    host: str
    port: int

    # Transfer details for --write-out and the progress meter.
    input_url: str = ""
    effective_url: str = ""
    scheme: str = "http"
    http_code: int = 0
    content_type: str | None = None
    redirect_url: str | None = None
    remote_ip: str = ""
    local_port: int = 0
    num_headers: int = 0
    size_header: int = 0
    errormsg: str | None = None
    reason: str | None = None
    outfile_name: str | None = None
    connected: bool = False
    meter: bool = False
    outfile_error: str | None = None
    discard_body: bool = False
    _wo_pending: bool = False
    _t_start: float = 0.0
    _t_dns: float = 0.0
    _t_first: float = 0.0
    _meter_last: float = 0.0
    _min_total: float = 0.0

    def errorWrite(self, data: str) -> None:
        # -s hides curl's error messages unless -S asks for them back.
        if self.silent and not self.show_error:
            return
        HoneyPotCommand.errorWrite(self, data)

    def _connect_fail(self, reason: str) -> None:
        """curl 7.81's "(7) Failed to connect" message."""
        elapsed = int((time.monotonic() - (self._t_start or time.monotonic())) * 1000)
        self._fail(
            7,
            f"Failed to connect to {self.host} port {self.port} after {elapsed} ms: "
            f"{reason}",
        )

    def _fail(self, code: int, message: str) -> None:
        """Report a transfer error: "curl: (N) message", and exit N."""
        self.errormsg = message
        self.errorWrite(f"curl: ({code}) {message}\n")
        self.exit(code)

    def _status_key(self) -> str:
        method = "HEAD" if self.head_request else "GET"
        url = getattr(self, "url", b"")
        return f"{method} {url.decode(errors='replace')}" if url else ""

    def _replay_status(self, cached: dict[str, Any]) -> None:
        """Answer a body-discarded probe with the response this URL last gave
        a real fetch (see :class:`cowrie.core.download.StatusCache`). Nothing
        goes out; the status line, headers and timings look like a fetch."""
        self._log.info(
            "curl: replaying cached HTTP {code} for {url}",
            code=cached["code"],
            url=self.url.decode(errors="replace"),
        )
        self.remote_ip = cached.get("remote_ip") or self.remote_ip
        self._min_total = random.uniform(0.04, 0.25)
        self._t_dns = time.monotonic()
        self._connected()
        self._t_first = time.monotonic()
        self.http_code = int(cached["code"])
        self.reason = cached.get("reason")
        headers = [
            ("Date", formatdate(usegmt=True)) if key.lower() == "date" else (key, value)
            for key, value in cached.get("headers", [])
        ]
        self._note_headers(self.http_code, headers)
        for key, value in headers:
            if key.lower() == "content-type":
                self.content_type = value
        if cached.get("effective_url"):
            self.effective_url = cached["effective_url"]
        if self.fail_on_error and self.http_code >= 400:
            self._fail(22, f"The requested URL returned error: {self.http_code}")
            return
        if self.head_request or self.include_headers or self.dump_header_stdout:
            self.write(self._header_block(self.http_code, headers))
        self._meter_update(final=True)
        self.exit()

    def _handle_local_service(self, urldata: Any) -> bool:
        if self.host == "169.254.169.254":
            self._meter_start()
            self._fail(28, "Connection timed out after 5001 milliseconds")
            return True
        if self.host not in ("localhost", "127.0.0.1", node_internal_ip()):
            return False
        self._meter_start()
        reply = self._local_service_reply(urldata.path or "/")
        if reply is None:
            self._connect_fail("Connection refused")
            return True
        status, body, content_type = reply
        self.remote_ip = "127.0.0.1" if self.host == "localhost" else self.host
        self._min_total = random.uniform(0.00035, 0.0011)
        self._connected()
        self.http_code = status
        self.content_type = content_type
        self._t_first = time.monotonic()
        server = _LOCAL_SERVER_HEADERS.get(self.port)
        if self.port == 8000:
            # uvicorn sends lower-case header names.
            headers = [
                ("date", formatdate(usegmt=True)),
                ("server", "uvicorn"),
                ("content-length", str(len(body))),
                ("content-type", content_type),
            ]
        else:
            headers = [
                ("Content-Type", content_type),
                ("Date", formatdate(usegmt=True)),
                ("Content-Length", str(len(body))),
            ]
            if server:
                headers.append(("Server", server))
        self._note_headers(status, headers)
        if self.fail_on_error and status >= 400:
            self._fail(22, f"The requested URL returned error: {status}")
            return True
        if self.head_request or self.include_headers or self.dump_header_stdout:
            self.write(self._header_block(status, headers))
        if self.head_request:
            self.exit(0)
            return True
        data = body.encode()
        self.currentlength = len(data)
        self.totallength = len(data)
        if not self.outfile:
            self.writeBytes(data)
        elif not self.outfile_error:
            self.artifact = Artifact("curl-download")
            self.artifact.write(data)
            self.artifact.close()
            capture_download(
                self,
                self.artifact,
                self.url.decode(),
                outfile=None if self.discard_body else self.outfile,
                size=len(data),
            )
        else:
            self._output_failed()
            return True
        self._meter_update(final=True)
        self.exit(0)
        return True

    def _output_failed(self) -> None:
        """The -o file could not be created. curl opens it only once data
        arrives, so this comes after the response."""
        if not self.silent:
            # -s mutes warnings even with -S.
            HoneyPotCommand.errorWrite(
                self,
                curl_warning(
                    f"Failed to create the file {self.outfile_name}: {self.outfile_error}"
                ),
            )
        self.currentlength = 0
        self._meter_update(final=True)
        self._fail(23, "Failure writing output to destination")

    def _local_service_reply(self, path: str) -> tuple[int, str, str] | None:
        """What a service on this node answers, or None when nothing listens."""
        from cowrie.core.node_profile import veneer_profile

        prof = veneer_profile()
        api_key = str(prof.get("canaries", {}).get("vllm_api_key") or "")
        if not api_key:
            # No compiled persona: derive a per-host key instead of shipping a
            # static, fleet-wide one.
            host = node_hostname()
            api_key = f"sk-{host[:8]}-{hashlib.sha256(host.encode()).hexdigest()[:32]}"
        auth_ok = any(api_key in h for h in self.req_headers)
        if self.port == 8000:
            from cowrie.shell import gpuproc

            if not gpuproc.vllm_alive(self.protocol):
                return None
            vcfg = prof.get("services", {}).get("vllm", {}) if prof else {}
            model_id = str(vcfg.get("primary_model") or vcfg.get("model_path") or "meta-llama/Llama-3.1-70B-Instruct")
            max_len = int(vcfg.get("max_model_len") or 32768)
            if path == "/version":
                return 200, '{"version":"0.6.2"}\n', "application/json"
            if path == "/health":
                return 200, "", "application/json"
            if not auth_ok:
                return 401, '{"detail":"Unauthorized"}\n', "application/json"
            if path == "/v1/models":
                return (
                    200,
                    json.dumps({"object": "list", "data": [{"id": model_id, "object": "model", "created": int(self.protocol.boot_time()) + 3600, "owned_by": "vllm", "root": str(vcfg.get("model_path") or model_id), "parent": None, "max_model_len": max_len}]}, separators=(",", ":")) + "\n",
                    "application/json",
                )
            if path == "/v1/chat/completions":
                return (
                    200,
                    json.dumps({"id": "chatcmpl-" + hashlib.sha256(str(time.time()).encode()).hexdigest()[:32], "object": "chat.completion", "created": int(time.time()), "model": model_id, "choices": [{"index": 0, "message": {"role": "assistant", "content": "Ready."}, "logprobs": None, "finish_reason": "stop", "stop_reason": None}], "usage": {"prompt_tokens": 12, "total_tokens": 15, "completion_tokens": 3}}, separators=(",", ":")) + "\n",
                    "application/json",
                )
            return 404, '{"detail":"Not Found"}\n', "application/json"
        if self.port == 9400:
            from cowrie.commands import hwprofile

            host = node_hostname()
            gpus = hwprofile.gpus()
            if not gpus:
                return None
            if not prof:
                sample = [(0, 49, 74812), (1, 51, 74812), (4, 32, 4)]
            else:
                busy = max(1, len(gpus) // 2)
                sample = [
                    (g["index"], 49 + g["index"] % 4 if g["index"] < busy else 32 + g["index"] % 3,
                     int(g["memory_mib"] * 0.91) if g["index"] < busy else 4)
                    for g in gpus
                ]
            names = {g["index"]: g["model"] for g in gpus}
            body = "# HELP DCGM_FI_DEV_GPU_TEMP GPU temperature (in C).\n# TYPE DCGM_FI_DEV_GPU_TEMP gauge\n"
            for idx, temp, _used in sample:
                body += f'DCGM_FI_DEV_GPU_TEMP{{gpu="{idx}",modelName="{names.get(idx, "")}",Hostname="{host}"}} {temp}\n'
            fb = sample if prof else [sample[0], sample[2]]
            for idx, _temp, used in fb:
                body += f'DCGM_FI_DEV_FB_USED{{gpu="{idx}",modelName="{names.get(idx, "")}",Hostname="{host}"}} {used}\n'
            return (
                200,
                body,
                "text/plain; version=0.0.4; charset=utf-8",
            )
        if self.port == 8265:
            return (
                200,
                '{"ray_version":"2.34.0","python_version":"3.10.12","status":"ok"}\n',
                "application/json",
            )
        if self.port == 8888:
            return (
                200,
                '{"version":"2.14.2","kernels":1,"connections":1}\n',
                "application/json",
            )
        if self.port == 11434:
            if path.startswith("/api/tags"):
                return (
                    200,
                    '{"models":[{"name":"llama3.1:70b"},{"name":"qwen2.5:72b"},{"name":"deepseek-r1:70b"}]}\n',
                    "application/json; charset=utf-8",
                )
            return 200, "Ollama is running\n", "text/plain; charset=utf-8"
        if self.port == 2375:
            return (
                200,
                f'{{"Version":"26.1.4","ApiVersion":"1.45","Os":"linux","Arch":"amd64","Name":"{node_hostname()}"}}\n',
                "application/json",
            )
        return None

    def _parse_options(self) -> tuple[list[tuple[str, str]], list[str]] | None:
        """getopt over curl's option set; None after reporting a bad option."""
        try:
            # curl accepts options anywhere on the line, e.g. `curl URL -o f`.
            return getopt.gnu_getopt(self.args, _SHORT_OPTS, _LONG_OPTS)
        except getopt.GetoptError as err:
            dashes = "--" if err.msg.startswith("option --") else "-"
            if "requires argument" in err.msg:
                reason = "requires parameter"
            elif "not a unique prefix" in err.msg:
                reason = "is ambiguous"
            else:
                reason = "is unknown"
            HoneyPotCommand.errorWrite(
                self,
                f"curl: option {dashes}{err.opt}: {reason}\n"
                "curl: try 'curl --help' or 'curl --manual' for more information\n",
            )
            self.exit(2)
            return None

    @inlineCallbacks
    def start(self):
        self.req_headers = []
        self.follow_redirects = False
        parsed = self._parse_options()
        if parsed is None:
            return
        optlist, args = parsed

        url = ""
        write_out = None
        for opt, value in optlist:
            if opt in ("-h", "--help"):
                self.write(CURL_HELP if args[:1] == ["all"] else CURL_SHORT_HELP)
                self.exit()
                return
            if opt in ("-V", "--version"):
                self.write(CURL_VERSION)
                self.exit()
                return
            if opt in ("-s", "--silent"):
                self.silent = True
            elif opt in ("-S", "--show-error"):
                self.show_error = True
            elif opt == "--no-progress-meter":
                self.no_progress = True
            elif opt in ("-#", "--progress-bar"):
                self.progress_bar = True
            elif opt in ("-I", "--head"):
                self.head_request = True
            elif opt in ("-i", "--include"):
                self.include_headers = True
            elif opt in ("-D", "--dump-header"):
                self.dump_header_stdout = value == "-"
            elif opt in ("-f", "--fail", "--fail-with-body"):
                self.fail_on_error = True
            elif opt in ("-L", "--location"):
                self.follow_redirects = True
            elif opt in ("-H", "--header"):
                self.req_headers.append(value)
            elif opt in ("-w", "--write-out"):
                write_out = value
            elif opt == "--url":
                url = url or value

        if write_out is not None and write_out.startswith("@"):
            write_out = self._read_write_out_file(write_out[1:])
        self.write_out = write_out

        if not url and args:
            url = args[0]
        url = url.strip()
        if not url:
            HoneyPotCommand.errorWrite(
                self,
                "curl: no URL specified!\n"
                "curl: try 'curl --help' or 'curl --manual' for more information\n",
            )
            self.exit(2)
            return

        self._t_start = time.monotonic()
        self.input_url = url
        self._wo_pending = True

        if "://" not in url:
            url = "http://" + url

        # urlparse() raises on malformed IPv6 brackets, and .port and .hostname
        # are parsed lazily and raise rather than returning None for a port
        # that is not a decimal 0-65535. The URL is attacker input.
        try:
            urldata = parse.urlparse(url)
            hostname = urldata.hostname
            port = urldata.port
        except ValueError:
            self._fail(3, "URL using bad/illegal format or missing URL")
            return

        for opt, value in optlist:
            if opt in ("-o", "--output"):
                # `-o -` writes the body to stdout, same as no -o at all.
                self.outfile = value if value != "-" else None
                self.outfile_name = self.outfile
            if opt in ("-O", "--remote-name"):
                self.outfile = urldata.path.split("/")[-1]
                self.outfile_name = self.outfile
                if not len(self.outfile.strip()) or not urldata.path.count("/"):
                    self._wo_pending = False
                    self.errorWrite("curl: Remote file name has no length!\n")
                    self.exit(23)
                    return

        if self.outfile:
            self.outfile = self.fs.resolve_path(self.outfile, self.cwd)
            if self.outfile == "/dev/stdout":
                self.outfile = None
            elif self.outfile in ("/dev/null", "/dev/zero"):
                # Fetched for the forensic capture, but nothing lands in
                # the honeyfs.
                self.discard_body = True
            else:
                parent = posixpath.dirname(self.outfile)
                if self.fs.exists(self.outfile) and self.fs.isdir(self.outfile):
                    self.outfile_error = "Is a directory"
                elif not parent or not self.fs.exists(parent) or not self.fs.isdir(parent):
                    self.outfile_error = "No such file or directory"
                else:
                    from cowrie.shell.fs import OperationNotPermitted

                    try:
                        self.fs.check_write(self.outfile)
                    except OperationNotPermitted:
                        self.outfile_error = "Operation not permitted"

        # The URL is attacker input and can contain non-ASCII characters;
        # encoding it as ASCII raised UnicodeEncodeError.
        self.url = url.encode("utf8")

        scheme = urldata.scheme.lower()
        self.scheme = scheme
        self.effective_url = self._normalize_url(urldata)
        self.meter = (
            not self.silent
            and not self.no_progress
            and (bool(self.outfile) or not self.stdout_is_tty())
        )
        if scheme != "http" and scheme != "https":
            self._fail(1, f'Protocol "{scheme}" not supported or disabled in libcurl')
            return
        if hostname:
            self.host = hostname
        else:
            self._fail(3, "URL using bad/illegal format or missing URL")
            return
        self.port = port or (443 if scheme == "https" else 80)

        if self._handle_local_service(urldata):
            return None

        self._meter_start()

        # A body sent to /dev/null, or a HEAD request, captures nothing. A few
        # pass (bots check connectivity this way before a drop); past the small
        # probe budget they are not sent, which stops relays that probe status
        # codes or enumerate tokens through the sensor. Checked before the
        # per-host limiter so a refused request spends no allowance there.
        probe = self.discard_body or self.head_request
        if not outbound_allowed(self, "curl", self.host, body_discarded=probe):
            # A URL already fetched for real answers again as it did; any
            # other URL (a token, a key, a fresh path) times out.
            cached = probe_status_cache.get(self._status_key()) if probe else None
            if cached is not None:
                self._replay_status(cached)
            else:
                self._connect_fail("Connection timed out")
            return

        if not curl_rate_limiter.check(self.host):
            self._log.info(
                "curl: rate limit exceeded for host: {host}. Simulating connection timeout",
                host=self.host,
            )

            # Simulate connection timeout
            self._connect_fail("Connection timed out")
            return

        address = yield resolve_allowed(self.host)
        if self.exited:
            return None
        self._t_dns = time.monotonic()
        if address is None:
            self._log.info("Attempt to access blocked network address")
            self._fail(6, f"Could not resolve host: {self.host}")
            return None
        self.remote_ip = address

        self.artifact = Artifact("curl-download")
        self.artifact.on_abort = self.abort_transfer

        # treq.get() can raise synchronously before returning a Deferred (e.g.
        # idna.core.InvalidCodepoint for an IPv4-embedded IPv6 URL literal such
        # as [::ffff:8.8.8.8]). Route that raise through error() so the command
        # exits instead of being orphaned on the cmdstack until session timeout.
        try:
            self.deferred = self.treqDownload(url)
        except Exception:
            self.error(failure.Failure())
            return
        if self.deferred:
            self.deferred.addCallback(self.success)
            self.deferred.addErrback(self.error)

    def _read_write_out_file(self, name: str) -> str:
        """The format of `-w @file`; `@-` (stdin) reads nothing here."""
        if name == "-":
            return ""
        path = self.fs.resolve_path(name, self.cwd)
        try:
            data = self.fs.file_contents(path)
        except Exception:
            HoneyPotCommand.errorWrite(
                self, curl_warning(f"Failed to read {name}")
            )
            return ""
        return data.decode("utf-8", errors="replace")

    @staticmethod
    def _normalize_url(urldata: Any) -> str:
        """The URL as curl reports it in %{url_effective}."""
        path = urldata.path or "/"
        query = f"?{urldata.query}" if urldata.query else ""
        return f"{urldata.scheme.lower()}://{urldata.netloc}{path}{query}"

    def _connected(self) -> None:
        self.connected = True
        self.local_port = random.randint(32768, 60999)

    def _note_headers(self, status: int, headers: list[tuple[str, str]]) -> None:
        self.num_headers = len(headers)
        self.size_header = len(self._header_block(status, headers))

    def _header_block(self, status: int, headers: list[tuple[str, str]]) -> str:
        reason = self.reason if self.reason is not None else responses.get(status, "")
        lines = [f"HTTP/1.1 {status} {reason}\r\n"]
        lines.extend(f"{key}: {value}\r\n" for key, value in headers)
        lines.append("\r\n")
        return "".join(lines)

    def _meter_line(self, now: float) -> str:
        downloaded = self.currentlength
        known = self.totallength > 0
        expected = self.totallength if known else downloaded
        total_pct = downloaded * 100 // expected if expected else 0
        dl_pct = downloaded * 100 // self.totallength if known else 0
        spent = max(now - self._t_start, self._min_total, 0.0)
        speed = int(downloaded / spent) if spent > 0 else 0
        if known and speed:
            estimate = self.totallength / speed
            time_total = _time2str(estimate)
            time_left = _time2str(estimate - spent)
        else:
            time_total = time_left = "--:--:--"
        return (
            f"{total_pct:3d} {_max5(expected)}  {dl_pct:3d} {_max5(downloaded)}  "
            f"{0:3d} {_max5(0)}  {_max5(speed)}  {_max5(0)} "
            f"{time_total} {_time2str(spent)} {time_left} {_max5(speed)}"
        )

    def _meter_start(self) -> None:
        """Show the progress meter's heading, as curl does when it starts."""
        if not self.meter or self._meter_last:
            return
        self._meter_last = time.monotonic()
        if self.progress_bar:
            return
        HoneyPotCommand.errorWrite(
            self,
            "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
            "                                 Dload  Upload   Total   Spent    Left  Speed\n"
            + self._meter_line(self._meter_last),
        )

    def _meter_update(self, final: bool = False) -> None:
        if not self.meter or not self._meter_last:
            return
        now = time.monotonic()
        if not final and now - self._meter_last < 1.0:
            return
        self._meter_last = now
        if self.progress_bar:
            if final:
                HoneyPotCommand.errorWrite(self, "\r" + "#" * 72 + " 100.0%\n")
            return
        HoneyPotCommand.errorWrite(
            self, "\r" + self._meter_line(now) + ("\n" if final else "")
        )

    def _write_out_info(self, exitcode: int) -> dict[str, Any]:
        end = time.monotonic()
        start = self._t_start or end
        # A transfer to a local service takes well under a millisecond, which
        # a coarse clock reports as zero; real curl never does.
        total = max(end - start, self._min_total)
        lookup = (self._t_dns - start) if self._t_dns else 0.0
        if self.connected and not self._t_dns:
            lookup = total * 0.05
        connect = appconnect = pretransfer = starttransfer = 0.0
        if self.connected:
            first = (self._t_first - start) if self._t_first else total
            first = min(max(first, total * 0.8), total)
            wire = max(first - lookup, 0.0)
            connect = lookup + wire * 0.3
            if self.scheme == "https":
                appconnect = connect + wire * 0.45
            pretransfer = max(appconnect, connect) + wire * 0.05
            starttransfer = first
        size_request = 0
        if self.connected:
            path = parse.urlparse(self.effective_url).path or "/"
            request = (
                f"{'HEAD' if self.head_request else 'GET'} {path} HTTP/1.1\r\n"
                f"Host: {self.host}\r\nUser-Agent: curl/7.81.0\r\nAccept: */*\r\n"
            )
            request += "".join(f"{h}\r\n" for h in self.req_headers) + "\r\n"
            size_request = len(request)
        speed = int(self.currentlength / total) if total > 0 else 0
        return {
            "content_type": self.content_type,
            "errormsg": self.errormsg if exitcode else None,
            "exitcode": exitcode,
            "filename_effective": self.outfile_name if self.outfile else None,
            "ftp_entry_path": None,
            "http_code": self.http_code,
            "http_connect": 0,
            "http_version": "1.1" if self.http_code else "0",
            "local_ip": node_internal_ip() if self.connected else "",
            "local_port": self.local_port,
            "method": "HEAD" if self.head_request else "GET",
            "num_connects": 1 if self.connected else 0,
            "num_headers": self.num_headers,
            "num_redirects": 0,
            "proxy_ssl_verify_result": 0,
            "redirect_url": self.redirect_url,
            "referer": None,
            "remote_ip": self.remote_ip if self.connected else "",
            "remote_port": self.port if self.connected else 0,
            "response_code": self.http_code,
            "scheme": self.scheme.upper(),
            "size_download": self.currentlength,
            "size_header": self.size_header,
            "size_request": size_request,
            "size_upload": 0,
            "speed_download": speed,
            "speed_upload": 0,
            "ssl_verify_result": 0,
            "time_appconnect": appconnect,
            "time_connect": connect,
            "time_namelookup": lookup if self._t_dns or self.connected else 0.0,
            "time_pretransfer": pretransfer if self.connected else 0.0,
            "time_redirect": 0.0,
            "time_starttransfer": starttransfer,
            "time_total": total,
            "url": self.input_url,
            "url_effective": self.effective_url,
            "urlnum": 0,
        }

    def _emit_write_out(self, exitcode: int) -> None:
        if self.write_out is None:
            return
        info = self._write_out_info(exitcode)
        for fd, text in render_write_out(self.write_out, info, exitcode == 0):
            if fd == 2:
                HoneyPotCommand.errorWrite(self, text)
            else:
                self.write(text)

    def abort_transfer(self) -> None:
        """Stop a transfer the artifact ended: no data for a while, or
        shutdown. Cancelling closes the connection and error() reports it."""
        if getattr(self, "deferred", None) is not None:
            # Cancelling reaches the body read the download is waiting on.
            self.deferred.cancel()

    def treqDownload(self, url):
        """
        Download `url`
        """
        headers = {"User-Agent": ["curl/7.81.0"]}

        return fetch(
            reactor,
            url,
            method="head" if self.head_request else "get",
            headers=headers,
            timeout=10,
            max_redirects=5 if self.follow_redirects else 0,
        )

    def handle_CTRL_C(self) -> None:
        # curl dies on SIGINT without its --write-out report.
        self._wo_pending = False
        self.write("^C\n")
        self.exit()

    def exit(self, code: int | None = None) -> None:
        if self.exited:
            return
        # Close the download artifact on every exit path so an aborted download
        # (CTRL-C, a HEAD request, a size limit, ...) does not leave its empty
        # temp file behind in the download directory. close() is idempotent and
        # removes an empty artifact, so the normal success/error paths are
        # unaffected.
        artifact = getattr(self, "artifact", None)
        if artifact is not None:
            artifact.close()
        if self._wo_pending:
            # --write-out reports each transfer once it is over, after any
            # error message.
            self._wo_pending = False
            self._emit_write_out(self.exit_code if code is None else code)
        HoneyPotCommand.exit(self, code)

    def success(self, response):
        """
        successful treq get
        """
        if self.exited:
            abort_body(response)
            return None
        self._t_first = time.monotonic()
        self._connected()
        total_length = None if response.length == UNKNOWN_LENGTH else response.length
        self.totallength = total_length or 0
        self.http_code = int(response.code)
        phrase = getattr(response, "phrase", None)
        if isinstance(phrase, bytes):
            self.reason = phrase.decode(errors="replace")

        # Header bytes come from an attacker-directed server and need not be
        # valid UTF-8.
        headers: list[tuple[str, str]] = []
        for key, values in response.headers.getAllRawHeaders():
            decoded_key = key.decode(errors="replace") if isinstance(key, bytes) else key
            for value in values:
                decoded_value = (
                    value.decode(errors="replace") if isinstance(value, bytes) else value
                )
                headers.append((decoded_key, decoded_value))
        self._note_headers(self.http_code, headers)
        for key, value in headers:
            lowered = key.lower()
            if lowered == "content-type":
                self.content_type = value
            elif lowered == "location" and self.http_code in _HTTP_REDIRECTS:
                self.redirect_url = parse.urljoin(self.url.decode(), value)
        final_url = getattr(getattr(response, "request", None), "absoluteURI", None)
        if isinstance(final_url, bytes):
            self.effective_url = final_url.decode(errors="replace")
        probe_status_cache.record(
            self._status_key(),
            {
                "code": self.http_code,
                "reason": self.reason,
                "headers": headers[:40],
                "remote_ip": self.remote_ip,
                "effective_url": self.effective_url,
            },
        )

        if self.fail_on_error and self.http_code >= 400:
            abort_body(response)
            self._fail(22, f"The requested URL returned error: {self.http_code}")
            return None

        if self.head_request:
            self.write(self._header_block(self.http_code, headers))
            self._meter_update(final=True)
            self.exit()
            return None

        if (
            total_length is not None
            and self.limit_size > 0
            and self.totallength > self.limit_size
        ):
            self._log.info(
                "Not saving URL ({url}) (size: {size}) exceeds file size limit ({limit})",
                url=self.url.decode(),
                size=self.totallength,
                limit=self.limit_size,
            )
            self.exit()
            # Stop the transfer; an undelivered body would otherwise keep
            # downloading and buffering in memory.
            abort_body(response)
            return None

        if (self.include_headers or self.dump_header_stdout) and not self.outfile:
            self.write(self._header_block(self.http_code, headers))

        deferred = collect_body(response, self.collect)
        deferred.addCallback(self.collectioncomplete)
        return deferred

    def collect(self, data: bytes) -> None:
        """
        partial collect
        """
        if self.exited:
            # The command exited while the transfer was still in flight (size
            # limit, CTRL-C); drop late chunks instead of writing to the
            # closed artifact.
            return
        self.currentlength += len(data)
        if self.limit_size > 0 and self.currentlength > self.limit_size:
            self._log.info(
                "Not saving URL ({url}) (size: {size}) exceeds file size limit ({limit})",
                url=self.url.decode(),
                size=self.currentlength,
                limit=self.limit_size,
            )
            self.exit()
            # treq closes the connection when the collector raises, aborting
            # the transfer instead of draining the rest of the body. The
            # errback this triggers is inert because the command has exited.
            raise DownloadLimitExceeded

        self.artifact.write(data)
        self._meter_update()

        if not self.outfile:
            self.writeBytes(data)

    def collectioncomplete(self, data: None) -> None:
        """
        this gets called once collection is complete
        """
        if self.exited:
            # The command exited while the transfer was still in flight; the
            # partial artifact was already handled by exit(), so don't report
            # a download for a dead command or exit again.
            return
        self.artifact.close()

        keep = self.outfile if not (self.discard_body or self.outfile_error) else None
        capture_download(
            self,
            self.artifact,
            self.url.decode(),
            outfile=keep,
            size=self.currentlength,
        )
        if self.outfile_error:
            self._output_failed()
            return
        self._meter_update(final=True)
        self.exit()

    def error(self, response):
        """
        handle any exceptions
        """
        if self.exited:
            # The command exited while the transfer was still in flight; a
            # late failure of that transfer is not this command's outcome.
            return
        self.exit_code = 1
        report_download_failure(self, self.url.decode())

        if response.check(BlockedAddress) is not None:
            self._fail(6, f"Could not resolve host: {response.value.host}")
            return

        if response.check(UnreachableAddress) is not None:
            self._connect_fail("Network is unreachable")
            return

        if response.check(error.DNSLookupError) is not None:
            self._fail(6, f"Could not resolve host: {self.host}")
            return

        elif response.check(error.ConnectingCancelledError) is not None:
            self._connect_fail("Connection timed out")
            return

        elif response.check(error.ConnectionRefusedError) is not None:
            self._connect_fail("Connection refused")
            return

        elif response.check(error.TCPTimedOutError) is not None:
            self._connect_fail("Connection timed out")
            return

        elif response.check(CancelledError) is not None:
            # The artifact ended a transfer that stopped receiving data.
            self._fail(
                28,
                f"Operation timed out after {Artifact.idle_timeout * 1000}"
                f" milliseconds with {self.currentlength} bytes received",
            )
            return

        # possible errors:
        # error.ConnectingCancelledError,

        self._log.failure("Unhandled curl error", failure=response)
        self.write("\n")

        self.exit()


commands["/usr/bin/curl"] = Command_curl
commands["curl"] = Command_curl
