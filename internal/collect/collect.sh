# xenolith-scan collect: writes a tar of an appliance's programs, libraries and package lists to
# standard output. It reads only: it creates, changes and starts nothing on the appliance.
# By hand:  sh collect.sh > /somewhere/else/appliance.tar
# The tar is whole only if the last line on the screen is "collect: done".
#
# Taken: executables, shared libraries, Java, Python, .NET and Node.js packages, package databases, license
# and notices files. Not taken, as far as names tell: configuration, keys, certificates, logs, data, home directories.
LC_ALL=C
export LC_ALL
say() { echo "collect: $*" >&2; }
newline='
'

for tool in find tar head; do
	command -v "$tool" >/dev/null 2>&1 || { say "there is no $tool here"; exit 3; }
done
if ! echo /dev/null | tar -cf /dev/null -T /dev/stdin 2>/dev/null; then
	say "this tar can't read a list of names (-T)"
	exit 3
fi

# Package databases and what the system calls itself.
databases() {
	for p in /etc/os-release /usr/lib/os-release /etc/openwrt_release /etc/alpine-release /etc/debian_version /etc/redhat-release \
		/etc/system-release /var/lib/dpkg/status /var/lib/dpkg/status.d /var/lib/rpm /usr/lib/sysimage/rpm /var/lib/pacman/local \
		/lib/apk/db/installed /usr/lib/apk/db/installed /usr/lib/opkg/status /usr/lib/opkg/info /var/lib/opkg/status /opt/var/lib/opkg/status; do
		[ -e "$p" ] && find "$p" -type f ! -path "*$newline*" ! -path '*\\*'
	done
}

# The wanted files below one directory, within its own filesystem, so network shares and /proc stay out. A name with a
# line break would read as two names, and a backslash means something to some tars: neither is taken.
wanted() {
	find "$1" -xdev \( -type d ! -path "$1" \( -name proc -o -name sys -o -name .ssh -o -name .gnupg -o -name .git -o -name private \
		-o -name secrets -o -name logs -o -name backup -o -name backups \) -prune \) -o \( -type f ! -path "*$newline*" ! -path '*\\*' \
		! -iname '*.key' ! -iname '*.pem' ! -iname '*.p12' ! -iname '*.pfx' ! -iname '*.jks' ! -iname '*.keystore' ! -iname '*.crt' ! -iname '*.cer' \
		! -iname '*.der' ! -iname '*.csr' ! -iname '*.ppk' ! -iname '*.kdb' ! -iname '*.kdbx' ! -iname '*.lic' ! -iname 'license*.dat' ! -iname 'id_rsa*' ! -iname 'id_dsa*' ! -iname 'id_ecdsa*' ! -iname 'id_ed25519*' \
		! -iname '*.htpasswd' ! -iname '*.pgpass' ! -iname '*.netrc' ! -iname '.env*' ! -iname '*.env' \
		\( -name '*.so' -o -name '*.so.*' -o -name '*.ko' -o -name '*.ko.*' -o -iname '*.jar' -o -iname '*.war' -o -iname '*.ear' \
		-o -iname '*.dll' -o -iname '*.exe' -o -name '*.deps.json' -o -name '*.whl' -o -name METADATA -o -name PKG-INFO -o -name '*.gemspec' \
		-o -name package.json -o -name package-lock.json -o -name composer.lock -o -name installed.json -o -name '*.asar' -o -name '*.min.js' \
		-o -iname '*license*' -o -iname '*licence*' -o -iname '*notice*' -o -iname 'copying*' -o -iname '*copyright*' -o -iname '*third*party*' \
		-o -name '*.cdx.json' -o -name '*.spdx.json' -o -name '*.spdx' \
		-o \( -perm -100 ! -iname '*.conf' ! -iname '*.config' ! -iname '*.cfg' ! -iname '*.cnf' ! -iname '*.ini' ! -iname '*.yaml' ! -iname '*.yml' \
		! -iname '*.json' ! -iname '*.xml' ! -iname '*.toml' ! -iname '*.properties' ! -iname '*.txt' ! -iname '*.csv' ! -iname '*.log' ! -iname '*.bak' \
		! -iname '*.sql' ! -iname '*.db' ! -iname '*.sqlite*' ! -iname '*.dump' ! -iname '*passw*.*' ! -iname '*credential*.*' ! -iname '*secret*.*' \) \) -print \)
	ended=$?
	[ "$ended" -lt 126 ] || echo "search cut off in $1" >&2
	return "$ended"
}
if ! wanted /dev/null >/dev/null 2>&1; then
	say "this find lacks an option that the search needs"
	exit 3
fi

# The usual places, by their real paths: /bin is often /usr/bin, and /opt a link to another disk.
places="/bin /sbin /lib /lib32 /lib64 /usr /opt /app /firmware"
usual() {
	for d in $places; do
		[ -d "$d" ] || continue
		real=$(cd -P "$d" 2>/dev/null && pwd -P) || { say "can't open $d"; continue; }
		if [ "$real" != "$d" ]; then
			for other in $places; do
				case "$real/" in "$other"/*) continue 2 ;; esac
			done
		fi
		wanted "$real"
		mounts "$real"
	done
}

# Says what below a directory the search leaves out: filesystems of their own, and links to directories elsewhere.
mounts() {
	find "$1" -xdev -type l ! -path "*$newline*" ! -path '*\\*' 2>/dev/null | while IFS= read -r link; do
		[ -d "$link" ] || continue
		to=$(cd -P "$link" 2>/dev/null && pwd -P) || continue
		case "$to/" in "${1%/}"/* | /proc/* | /sys/* | /dev/* | /run/* | /etc/* | /tmp/* | /) continue ;; esac
		for other in $places; do
			case "$to/" in "$other"/*) continue 2 ;; esac
		done
		say "not searched: $link leads to $to (--path $to takes it)"
	done
	[ -r /proc/mounts ] || return 0
	while read -r _ at _; do
		case "$at" in /proc/* | /sys/* | /dev/* | /proc | /sys | /dev) ;; "${1%/}"/*) say "not searched: $at is a filesystem of its own (--path $at takes it)" ;; esac
	done </proc/mounts
}

[ "$(id -u 2>/dev/null)" = 0 ] || say "not running as root: what this user can't read is missing"
for d in "$@"; do
	real=$(cd -P "$d" 2>/dev/null && pwd -P) || { say "--path $d: no such directory, or it can't be opened"; exit 5; }
	[ -n "$(wanted "$real" 2>/dev/null | head -n 1)" ] || { say "--path $d: nothing in it to take"; exit 5; }
done

say "reading programs, libraries and package lists"
# The tar goes to the real standard output; what find and tar complain about comes through the pipe, and is counted.
exec 3>&1
{
	{
		databases
		usual
		for d in "$@"; do
			real=$(cd -P "$d" && pwd -P) && wanted "$real" && mounts "$real"
		done
	} | tar -cf - -T /dev/stdin >&3
	echo "tar ended with $?"
} 2>&1 | {
	lines=0
	code=9
	broken=0
	while IFS= read -r line; do
		case "$line" in
		"tar ended with "*) code=${line##* } ;;
		"search cut off in "* | *"not recoverable"* | *"rote only"* | *"rite error"* | *"o space left"*)
			say "$line"
			broken=1
			;;
		"collect: "*) echo "$line" >&2 ;;
		*"emoving leading"*) ;;
		*)
			lines=$((lines + 1))
			[ "$lines" -gt 10 ] || say "$line"
			;;
		esac
	done
	[ "$lines" -le 10 ] || say "and $((lines - 10)) more lines like these"
	[ "$lines" = 0 ] || say "what these lines name is missing from the tar"
	# 1 and 2: a file couldn't be read, or changed or went away meanwhile. It is named above.
	[ "$broken" = 0 ] || { say "this tar is not whole"; exit 4; }
	[ "$code" -le 2 ] || { say "tar ended with $code"; exit 4; }
	say "done"
}
