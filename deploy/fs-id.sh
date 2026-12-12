# shellcheck shell=bash
# Sourced by the scripts that need the filesystem's id.

# The filesystem's id, from its CA certificate in file $1: the id that the
# certificate's name ends with, or else a hash of the certificate. The same
# as `fs_id` in client/src/lib.rs.
fs_id() {
    local named
    named=$(openssl x509 -in "$1" -noout -subject |
        sed -n 's/.*raft5fs CA \([0-9a-f]\{16\}\)$/\1/p')
    if [[ -n $named ]]; then
        echo "$named"
    else
        openssl x509 -in "$1" -outform der | sha256sum | cut -c1-16
    fi
}
