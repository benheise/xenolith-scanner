# xenolith-scan collect: writes a tar of an appliance's programs, libraries and package lists to
# standard output. It reads only: it creates, changes and starts nothing on the appliance.
# By hand:  sh collect.sh > /somewhere/else/appliance.tar
#
# Taken: executables, shared libraries, Java, Python, .NET and Node.js packages, package databases, license
# and notices files. Not taken: configuration, keys, logs, home directories and data.
LC_ALL=C
export LC_ALL
say() { echo "collect: $*" >&2; }

for tool in find tar; do
	command -v "$tool" >/dev/null 2>&1 || { say "there is no $tool here"; exit 3; }
done
if ! echo /dev/null | tar -cf /dev/null -T /dev/stdin 2>/dev/null; then
	say "this tar can't read a list of names (-T)"
	exit 3
fi
[ "$(id -u 2>/dev/null)" = 0 ] || say "not running as root: what this user can't read is missing"

# Package databases and what the system calls itself.
databases() {
	for p in /etc/os-release /usr/lib/os-release /etc/openwrt_release /etc/alpine-release /etc/debian_version /etc/redhat-release \
		/etc/system-release /var/lib/dpkg/status /var/lib/dpkg/status.d /var/lib/rpm /usr/lib/sysimage/rpm /var/lib/pacman/local \
		/lib/apk/db/installed /usr/lib/apk/db/installed /usr/lib/opkg/status /usr/lib/opkg/info /var/lib/opkg/status /opt/var/lib/opkg/status; do
		[ -e "$p" ] && find "$p" -type f 2>/dev/null
	done
}

# Each place is searched within its own filesystem, so network shares and /proc below it stay out.
programs() {
	for d in /bin /sbin /lib /lib32 /lib64 /usr /opt /app /firmware "$@"; do
		[ -d "$d" ] || continue
		[ -L "$d" ] && case " $* " in *" $d "*) ;; *) continue ;; esac
		find "$d" -xdev \( -type d \( -name proc -o -name sys -o -name .ssh -o -name .gnupg -o -name .git -o -name private -o -name secrets -o -name logs -o -name backup -o -name backups \) -prune \) -o \
			\( -type f ! -name '*.key' ! -name '*.pem' ! -name '*.p12' ! -name '*.pfx' ! -name '*.jks' ! -name '*.keystore' ! -name 'id_rsa*' ! -name 'id_ed25519*' ! -name 'id_ecdsa*' \
			! -name '*.log' ! -name '*.conf' ! -name '*.cfg' ! -name '*.ini' ! -name '*.env' ! -name '.env*' ! -name '*.bak' ! -name '*.sql' \
			\( -perm -100 -o -name '*.so' -o -name '*.so.*' -o -name '*.ko' -o -name '*.ko.*' -o -name '*.jar' -o -name '*.war' -o -name '*.ear' \
			-o -name '*.dll' -o -name '*.exe' -o -name '*.deps.json' -o -name '*.whl' -o -name 'METADATA' -o -name 'PKG-INFO' -o -name '*.gemspec' \
			-o -name package.json -o -name package-lock.json -o -name composer.lock -o -name installed.json -o -name '*.asar' -o -name '*.min.js' \
			-o -iname '*license*' -o -iname '*licence*' -o -iname '*notice*' -o -iname 'copying*' -o -iname '*copyright*' -o -iname '*third*party*' \
			-o -name '*.cdx.json' -o -name '*.spdx.json' -o -name '*.spdx' \) -print \) 2>/dev/null
	done
}

say "reading programs, libraries and package lists"
# A line that isn't an absolute path is the rest of a name with a line break in it.
{ databases; programs "$@"; } | grep '^/' | sort -u | tar -cf - -T /dev/stdin 2>/dev/null
code=$?
# 1 is "some file could not be read or changed meanwhile", which a running system always has.
[ "$code" -le 1 ] || { say "tar ended with $code"; exit 4; }
say "done"
