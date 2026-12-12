#!/usr/bin/env bash
# Makes all the secrets that the cluster needs, in the cluster repo's
# secrets/ (RAFT5FS_CLUSTER). Secret files are written sops-encrypted;
# certificates and public keys as they are. Commit and push the cluster
# repo after.
#
#   ./certs.sh          make whatever is missing: both CAs, every
#                       certificate, the WireGuard keys, the shared secrets
#                       and the passwords. Safe to run again, e.g. after
#                       adding a node to cluster.conf.
#                       Signing a certificate needs the CA identity:
#                       eval "$(./unlock --ca <file>)" first.
#   ./certs.sh renew    issue every certificate again (the CAs stay), for
#                       renewal or after the nodes' names or addresses
#                       changed. Then install.sh each node, one at a time.
#   ./certs.sh rotate-wg
#                       new WireGuard keys and preshared keys for every
#                       node. Then install.sh --no-check --all.
#   ./certs.sh rotate-secrets
#                       new jwt.secret and token.key. Then
#                       install.sh --no-check --all; users log in again.
#   ./certs.sh new-ca   start moving the store to a new internal CA, of
#                       CERT_KEY's type. The old CA stays trusted until
#                       new-ca --finish. docs/admin/changing-algorithms.md
#                       has every step.
#   ./certs.sh new-ca --finish
#                       stop trusting the old internal CA, once every node
#                       has a certificate from the new one.
#   ./certs.sh new-ca fs-ca
#                       start moving the users' devices to a new fs-ca. The
#                       servers tell each device that connects about it.
#                       Nothing else changes yet.
#   ./certs.sh new-ca fs-ca --switch
#                       give the servers a certificate from the new fs-ca,
#                       once every device has connected since. One that
#                       hasn't can't connect after this, until its user runs
#                       raft5fs profile set-ca.
#   ./certs.sh new-ca fs-ca --finish
#                       tell devices to stop trusting the old fs-ca.
#
# New CAs get CERT_KEY's key type (cluster.conf): ml-dsa-65 unless set.
# A certificate gets the key type of the CA that signs it.
#
# Two separate CAs:
#   internal-ca  the store's: its nodes' peer and client mTLS. Only the
#                servers ever see it. Each node has one certificate, for
#                its WireGuard address, used as the store node, as the
#                filesystem server logging in to the store, and by the
#                admin shell.
#   fs-ca        the filesystem servers' public port. Users get fs-ca.pem,
#                to mount with (--ca); one certificate covers every
#                server's public name and address.
. "$(dirname "$0")/lib.sh"

renew=false
action="make"
case ${1:-} in
"") ;;
renew) renew=true ;;
rotate-wg | rotate-secrets) action=$1 ;;
new-ca)
    case "${2:-} ${3:-}" in
    " ") action="new-ca" ;;
    "--finish ") action="finish-ca" ;;
    "fs-ca ") action="new-fs-ca" ;;
    "fs-ca --switch") action="switch-fs-ca" ;;
    "fs-ca --finish") action="finish-fs-ca" ;;
    *) die "usage: certs.sh new-ca [--finish] | new-ca fs-ca [--switch | --finish]" ;;
    esac
    ;;
*) die "usage: certs.sh [renew | rotate-wg | rotate-secrets | new-ca ...]" ;;
esac
CERT_KEY=${CERT_KEY:-ml-dsa-65}

command -v openssl >/dev/null || die "openssl isn't installed"
command -v wg >/dev/null || die "wg isn't installed (the wireguard-tools package)"

umask 077
mkdir -p "$STORE"
open_secrets
mkdir -p "$SECRETS/nodes" "$SECRETS/wg"

# A path for messages: relative to secrets/, not the temporary directory.
shown() {
    echo "secrets/${1#"$SECRETS"/}"
}

# The openssl -newkey arguments for key type $1, into the array NEWKEY.
newkey() {
    case $1 in
    ec) NEWKEY=(ec -pkeyopt ec_paramgen_curve:prime256v1) ;;
    ml-dsa-65)
        openssl genpkey -algorithm ML-DSA-65 -out /dev/null 2>/dev/null ||
            die "this openssl ($(openssl version)) can't make ML-DSA-65 keys: install OpenSSL 3.5 or later (or, for a new CA, set CERT_KEY=ec in cluster.conf)"
        NEWKEY=(ML-DSA-65)
        ;;
    *) die "CERT_KEY ($1) must be ml-dsa-65 or ec" ;;
    esac
}

# The key type of certificate $1, as `newkey` takes it.
key_type() {
    local alg
    alg=$(openssl x509 -in "$1" -noout -text | sed -n 's/^ *Public Key Algorithm: *//p' | head -n1)
    case $alg in
    id-ecPublicKey) echo ec ;;
    ML-DSA-65) echo ml-dsa-65 ;;
    *) die "$(shown "$1") has a $alg key, which certs.sh doesn't make" ;;
    esac
}

# A random secret, written one time.
secret() {
    local file=$1 bytes=$2
    [[ -f $file ]] && return
    head -c "$bytes" /dev/urandom | base64 -w0 >"$file"
    echo "made $(shown "$file")"
}

# A self-signed CA with common name $2, of CERT_KEY's type, made one time:
# $1.pem, and its key $3.key (by default $1.key).
ca() {
    local name=$1 cn=$2 key=${3:-$1}
    [[ -f $SECRETS/$name.pem ]] && return
    mkdir -p "$(dirname "$SECRETS/$key")"
    newkey "$CERT_KEY"
    openssl req -x509 -newkey "${NEWKEY[@]}" -nodes \
        -days 3650 -subj "/CN=$cn" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -keyout "$SECRETS/$key.key" -out "$SECRETS/$name.pem" 2>/dev/null
    echo "made $(shown "$SECRETS/$name.pem") ($CERT_KEY)"
}

# A certificate $out.pem / $out.key from CA $ca, for subjectAltName $san and
# extended key usage $eku. Skipped if it exists and this is not a renewal.
leaf() {
    local out=$1 ca=$2 cn=$3 san=$4 eku=$5
    if [[ -f $out.pem ]] && ! $renew; then return; fi
    [[ -f $SECRETS/$ca.key ]] ||
        die "issuing $(shown "$out.pem") needs the CA identity: eval \"\$(./unlock --ca <file>)\""
    local type
    type=$(key_type "$SECRETS/$ca.pem")
    newkey "$type"
    openssl req -newkey "${NEWKEY[@]}" -nodes \
        -subj "/CN=$cn" -keyout "$out.key" -out "$out.csr" 2>/dev/null
    printf '%s\n' \
        'basicConstraints=critical,CA:FALSE' \
        'keyUsage=critical,digitalSignature' \
        "extendedKeyUsage=$eku" \
        "subjectAltName=$san" >"$out.ext"
    openssl x509 -req -in "$out.csr" -CA "$SECRETS/$ca.pem" -CAkey "$SECRETS/$ca.key" \
        -CAcreateserial -days "$CERT_DAYS" -extfile "$out.ext" -out "$out.pem" 2>/dev/null
    rm -f "$out.csr" "$out.ext"
    echo "issued $(shown "$out.pem") ($san)"
}

# Whether every node's installed store CA file trusts internal-ca.pem, as
# install.sh puts it there after `new-ca`.
every_node_trusts_new_ca() {
    local node installed new
    new=$(cat "$SECRETS/internal-ca.pem")
    for node in $(node_names); do
        installed=$(as_root "$node" cat /etc/raft5/internal-ca.pem) ||
            die "can't read $node's /etc/raft5/internal-ca.pem"
        [[ $installed == *"$new"* ]] || return 1
    done
}

# Whether every node presents a certificate from internal-ca.pem.
every_node_has_new_cert() {
    local node cert
    for node in $(node_names); do
        cert=$(as_root "$node" cat /etc/raft5/node.pem) ||
            die "can't read $node's /etc/raft5/node.pem"
        openssl verify -CAfile "$SECRETS/internal-ca.pem" <(echo "$cert") >/dev/null 2>&1 ||
            return 1
    done
}

# Whether every node tells users' devices about fs-ca.next.pem.
every_node_announces_next_fs_ca() {
    local node installed next
    next=$(cat "$SECRETS/fs-ca.next.pem")
    for node in $(node_names); do
        installed=$(as_root "$node" cat /etc/raft5fs/fs-ca.pem) ||
            die "can't read $node's /etc/raft5fs/fs-ca.pem"
        [[ $installed == *"$next"* ]] || return 1
    done
}

# Whether every node serves with a certificate from fs-ca.pem.
every_node_has_new_fs_cert() {
    local node cert
    for node in $(node_names); do
        cert=$(as_root "$node" cat /etc/raft5fs/fs.pem) ||
            die "can't read $node's /etc/raft5fs/fs.pem"
        openssl verify -CAfile "$SECRETS/fs-ca.pem" <(echo "$cert") >/dev/null 2>&1 ||
            return 1
    done
}

# The next fs-ca's key, until it becomes fs-ca.key. Under operator/, which
# .sops.yaml already seals to the offline CA identity only.
NEXT_KEY=operator/fs-ca-next

case $action in
new-fs-ca)
    [[ ! -f $SECRETS/fs-ca.next.pem && ! -f $SECRETS/fs-ca.prev.pem ]] ||
        die "a change of fs-ca is already under way: go on with --switch or --finish"
    # It names the filesystem's id, so everything filed under the id stays
    # valid: users' trusted keys, public links, and the web app's config.
    ca fs-ca.next "raft5fs CA $(fs_id "$SECRETS/fs-ca.pem")" "$NEXT_KEY"
    ;;
switch-fs-ca)
    [[ -f $SECRETS/fs-ca.next.pem ]] || die "start with ./certs.sh new-ca fs-ca"
    [[ -f $SECRETS/$NEXT_KEY.key ]] ||
        die "issuing secrets/fs.pem needs the CA identity: eval \"\$(./unlock --ca <file>)\""
    every_node_announces_next_fs_ca ||
        die "a node doesn't tell devices about the new fs-ca yet: ./install.sh --all first"
    mv "$SECRETS/fs-ca.pem" "$SECRETS/fs-ca.prev.pem"
    mv "$SECRETS/fs-ca.next.pem" "$SECRETS/fs-ca.pem"
    mv "$SECRETS/$NEXT_KEY.key" "$SECRETS/fs-ca.key"
    rm -f "$SECRETS/fs.pem"
    echo "the old fs-ca is now fs-ca.prev.pem: still trusted by devices, no longer signing"
    ;;
finish-fs-ca)
    [[ -f $SECRETS/fs-ca.prev.pem ]] || die "no change of fs-ca has reached --switch"
    every_node_has_new_fs_cert ||
        die "a node still has a certificate from the old fs-ca: ./install.sh --all first"
    rm -f "$SECRETS/fs-ca.prev.pem" "$STORE/fs-ca.prev.pem"
    echo "devices will stop trusting the old fs-ca"
    ;;
rotate-wg)
    rm -f "$SECRETS"/wg/*.key "$SECRETS"/wg/*.pub
    echo "removed the WireGuard keys; making new ones"
    ;;
rotate-secrets)
    rm -f "$SECRETS/jwt.secret" "$SECRETS/token.key"
    echo "removed jwt.secret and token.key; making new ones"
    ;;
new-ca)
    [[ ! -f $SECRETS/internal-ca.prev.pem ]] ||
        die "a CA change is already under way: finish it with ./certs.sh new-ca --finish"
    mv "$SECRETS/internal-ca.pem" "$SECRETS/internal-ca.prev.pem"
    rm -f "$SECRETS/internal-ca.key"
    echo "the old internal CA is now internal-ca.prev.pem: still trusted, no longer signing"
    ;;
finish-ca)
    [[ -f $SECRETS/internal-ca.prev.pem ]] || die "no CA change is under way"
    every_node_has_new_cert ||
        die "a node still has a certificate from the old CA: ./certs.sh renew, then ./install.sh --all"
    rm -f "$SECRETS/internal-ca.prev.pem" "$STORE/internal-ca.prev.pem"
    echo "stopped trusting the old internal CA"
    ;;
esac
if $renew && [[ -f $SECRETS/internal-ca.prev.pem ]]; then
    every_node_trusts_new_ca ||
        die "a node doesn't trust the new internal CA yet: ./install.sh --all first"
fi

ca internal-ca "raft5fs internal CA"
# A CA that names the filesystem's id can be replaced (new-ca fs-ca).
ca fs-ca "raft5fs CA $(openssl rand -hex 8)"

# The store's token-signing secret, and the filesystem servers' session key.
# Each one is the same on every node.
secret "$SECRETS/jwt.secret" 48
secret "$SECRETS/token.key" 48
# Passwords for the store's administrator and the filesystem servers' store
# account.
secret "$SECRETS/admin.pw" 24
secret "$SECRETS/store.pw" 24

fs_san=()
while read -r name public_ip wg_ip public_name; do
    leaf "$SECRETS/nodes/$name" internal-ca "$name" "IP:$wg_ip" serverAuth,clientAuth
    [[ $public_name != - ]] && fs_san+=("DNS:$public_name")
    fs_san+=("IP:$public_ip")
    if [[ ! -f $SECRETS/wg/$name.key ]]; then
        wg genkey >"$SECRETS/wg/$name.key"
        echo "made WireGuard key for $name"
    fi
    wg pubkey <"$SECRETS/wg/$name.key" >"$SECRETS/wg/$name.pub"
done < <(nodes)

# A preshared key for each pair of nodes. WireGuard mixes it into its key
# exchange, so the tunnels stay secret even if Curve25519 is broken.
mapfile -t names < <(node_names)
for ((i = 0; i < ${#names[@]}; i++)); do
    for ((j = i + 1; j < ${#names[@]}; j++)); do
        psk=$SECRETS/$(psk_file "${names[i]}" "${names[j]}")
        if [[ ! -f $psk ]]; then
            wg genpsk >"$psk"
            echo "made WireGuard preshared key for ${names[i]} and ${names[j]}"
        fi
    done
done

san=$(IFS=,; echo "${fs_san[*]}")
# Also issue it again when the nodes' public names or addresses change.
if [[ $(cat "$SECRETS/fs.san" 2>/dev/null) != "$san" ]]; then
    rm -f "$SECRETS/fs.pem"
fi
leaf "$SECRETS/fs" fs-ca raft5fs "$san" serverAuth
echo "$san" >"$SECRETS/fs.san"

seal_secrets
# Only once the new files are in the cluster repo.
if [[ $action == switch-fs-ca ]]; then
    rm -f "$STORE/fs-ca.next.pem" "$STORE/$NEXT_KEY.key.sops"
fi
echo
if ((SEALED)) || [[ $action == finish-ca || $action == finish-fs-ca ]]; then
    echo "commit and push the cluster repo ($CLUSTER)."
else
    echo "nothing to make or renew."
fi
case $action in
rotate-wg | rotate-secrets)
    echo "then: ./install.sh --no-check --all, and ./status.sh. Nodes can't reach" \
        "the ones not yet installed, so install them all at once."
    ;;
new-ca)
    echo "then: ./install.sh --all (every node trusts both CAs), ./certs.sh renew," \
        "./install.sh --all (every node gets a certificate from the new CA)," \
        "./certs.sh new-ca --finish, ./install.sh --all."
    ;;
finish-ca | finish-fs-ca) echo "then: ./install.sh --all." ;;
new-fs-ca)
    echo "then: ./install.sh --all. Each device learns the new fs-ca the next" \
        "time it connects. Once every device of every user has, with raft5fs" \
        "0.2.0 or later: ./certs.sh new-ca fs-ca --switch."
    ;;
switch-fs-ca)
    echo "then: ./install.sh --all, ./certs.sh new-ca fs-ca --finish, and" \
        "./install.sh --all."
    ;;
esac
echo "users mount with --ca fs-ca.pem: $STORE/fs-ca.pem"
