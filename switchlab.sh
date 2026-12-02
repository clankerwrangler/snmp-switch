#!/usr/bin/env bash
# Interactive and CLI Docker launcher for Switch Lab (pure Bash 3.2+, no host Python).
set -euo pipefail

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$SCRIPT_DIR"
ENV_FILENAME=".env"
OVERRIDE_FILENAME="compose.multi.override.yaml"
DEFAULT_COMPOSE_FILE="compose.yaml"
HOST_COMPOSE_FILE="compose.host.yaml"
BRIDGE_COMPOSE_FILE="${DEFAULT_COMPOSE_FILE}:${OVERRIDE_FILENAME}"
DEFAULT_DATA_DIR="./data"
DEFAULT_KEY_DIR="./secrets"
DEFAULT_CONTAINER_UID=10001
DEFAULT_CONTAINER_GID=10001

# Parallel arrays populated by build_bridge_mappings
MAP_INDEX=()
MAP_HOST_IP=()
MAP_HOST_SNMP=()
MAP_CONT_SNMP=()
MAP_HOST_COA=()
MAP_CONT_COA=()
MAP_MGMT_IP=()
MAP_USES_BASE=()

# Parallel arrays populated by parse_host_ips / parse_bridge_ips
PARSED_IPS=()

# Output globals used to avoid subshell losses when returning structured data
ENV_RENDERED=""
STORAGE_EXTRA_UID=""
STORAGE_EXTRA_GID=""
SETUP_UID_VAL=""
SETUP_GID_VAL=""
SETUP_REM_UID=0
SETUP_REM_GID=0

trim() {
    local s="$1"
    s="${s%$'\r'}"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

die_usage() {
    printf 'Error: %s\n' "$1" >&2
    exit 2
}

die_runtime() {
    printf 'Error: %s\n' "$1" >&2
    exit 1
}

is_valid_ipv4() {
    local ip="$1"
    case "$ip" in
        ""|*[!0-9.]*|.*|*.|*..*) return 1 ;;
    esac
    local without_dots="${ip//./}"
    if [ $(( ${#ip} - ${#without_dots} )) -ne 3 ]; then
        return 1
    fi
    local o1="" o2="" o3="" o4="" extra=""
    local IFS='.'
    read -r o1 o2 o3 o4 extra <<< "$ip"
    [ -n "$extra" ] && return 1
    local oct
    for oct in "$o1" "$o2" "$o3" "$o4"; do
        case "$oct" in
            ""|*[!0-9]*|0[0-9]*) return 1 ;;
        esac
        if [ "${#oct}" -gt 3 ] || [ "$oct" -lt 0 ] || [ "$oct" -gt 255 ]; then
            return 1
        fi
    done
    return 0
}

validate_ipv4() {
    local raw="$1"
    local label="${2:-IP address}"
    local text
    text="$(trim "$raw")"
    if ! is_valid_ipv4 "$text"; then
        die_usage "Invalid ${label}: '${raw}'"
    fi
    printf '%s' "$text"
}

validate_port() {
    local raw="$1"
    local label="${2:-port}"
    local text
    text="$(trim "$raw")"
    case "$text" in
        ""|*[!0-9]*) die_usage "Invalid ${label}: '${raw}'" ;;
    esac
    # Strip leading zeros before numeric check to avoid octal interpretation or overflow.
    local stripped="${text#"${text%%[!0]*}"}"
    if [ -z "$stripped" ]; then
        stripped="0"
    fi
    if [ "${#stripped}" -gt 5 ]; then
        die_usage "Invalid ${label} (must be 1-65535): ${stripped}"
    fi
    local port=$((10#$stripped))
    if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        die_usage "Invalid ${label} (must be 1-65535): ${port}"
    fi
    printf '%s' "$port"
}

validate_restart() {
    local raw="$1"
    local policy
    policy="$(trim "$raw")"
    case "$policy" in
        no|unless-stopped) printf '%s' "$policy" ;;
        *) die_usage "Invalid restart policy '${raw}'; choose from: no, unless-stopped" ;;
    esac
}

is_valid_prefix() {
    local pfx="$1"
    case "$pfx" in
        ""|*[!0-9]*|0[0-9]*) return 1 ;;
    esac
    if [ "${#pfx}" -gt 2 ] || [ "$pfx" -lt 0 ] || [ "$pfx" -gt 32 ]; then
        return 1
    fi
    return 0
}

parse_host_ips() {
    local raw="$1"
    PARSED_IPS=()
    local rest="$raw"
    local item="" token="" ip_part="" pfx_part=""
    while :; do
        if [[ "$rest" == *,* ]]; then
            item="${rest%%,*}"
            rest="${rest#*,}"
        else
            item="$rest"
            rest=""
        fi
        token="$(trim "$item")"
        if [ -n "$token" ]; then
            if [[ "$token" != */* ]]; then
                die_usage "Host IP must include CIDR prefix (e.g. 192.0.2.11/24): '${token}'"
            fi
            ip_part="${token%%/*}"
            pfx_part="${token#*/}"
            if [[ "$pfx_part" == */* ]] || ! is_valid_ipv4 "$ip_part" || ! is_valid_prefix "$pfx_part"; then
                die_usage "Invalid IPv4/prefix entry: '${token}'"
            fi
            PARSED_IPS+=("${ip_part}/${pfx_part}")
        fi
        if [ -z "$rest" ]; then
            break
        fi
    done
}

parse_bridge_ips() {
    local raw="$1"
    PARSED_IPS=()
    local seen=" "
    local rest="$raw"
    local item="" token="" ip_part="" pfx_part=""
    while :; do
        if [[ "$rest" == *,* ]]; then
            item="${rest%%,*}"
            rest="${rest#*,}"
        else
            item="$rest"
            rest=""
        fi
        token="$(trim "$item")"
        if [ -n "$token" ]; then
            if [[ "$token" == */* ]]; then
                ip_part="${token%%/*}"
                pfx_part="${token#*/}"
                if [[ "$pfx_part" == */* ]] || ! is_valid_ipv4 "$ip_part" || ! is_valid_prefix "$pfx_part"; then
                    die_usage "Invalid IPv4 address: '${token}'"
                fi
            else
                ip_part="$token"
                if ! is_valid_ipv4 "$ip_part"; then
                    die_usage "Invalid IPv4 address: '${token}'"
                fi
            fi
            case "$seen" in
                *" ${ip_part} "*) ;;
                *)
                    seen="${seen}${ip_part} "
                    PARSED_IPS+=("$ip_part")
                    ;;
            esac
        fi
        if [ -z "$rest" ]; then
            break
        fi
    done
    if [ "${#PARSED_IPS[@]}" -eq 0 ]; then
        die_usage "Provide at least one IPv4 address."
    fi
}

is_usable_local_ipv4() {
    local ip="$1"
    is_valid_ipv4 "$ip" || return 1
    case "$ip" in
        127.*|0.0.0.0) return 1 ;;
    esac
    return 0
}

detect_local_ipv4() {
    local candidate=""
    # Linux kernel route table lookup (sends no packets)
    if command -v ip >/dev/null 2>&1; then
        local out="" prev="" word=""
        out="$(ip -4 route get 192.0.2.1 2>/dev/null || true)"
        for word in $out; do
            if [ "$prev" = "src" ]; then
                candidate="$word"
                break
            fi
            prev="$word"
        done
        if is_usable_local_ipv4 "$candidate"; then
            printf '%s' "$candidate"
            return 0
        fi
    fi

    # macOS / BSD route + ipconfig lookup (sends no packets)
    if command -v route >/dev/null 2>&1 && command -v ipconfig >/dev/null 2>&1; then
        local iface="" line=""
        while IFS= read -r line; do
            case "$line" in
                *interface:*)
                    iface="$(trim "${line#*interface:}")"
                    break
                    ;;
            esac
        done <<EOF
$(route -n get 192.0.2.1 2>/dev/null || true)
EOF
        if [ -n "$iface" ]; then
            candidate="$(trim "$(ipconfig getifaddr "$iface" 2>/dev/null || true)")"
            if is_usable_local_ipv4 "$candidate"; then
                printf '%s' "$candidate"
                return 0
            fi
        fi
    fi

    # Linux fallback via hostname -I
    if command -v hostname >/dev/null 2>&1; then
        local word=""
        for word in $(hostname -I 2>/dev/null || true); do
            if is_usable_local_ipv4 "$word"; then
                printf '%s' "$word"
                return 0
            fi
        done
    fi

    # BSD / macOS fallback via ifconfig
    if command -v ifconfig >/dev/null 2>&1; then
        local line="" rest=""
        while IFS= read -r line; do
            case "$line" in
                *"inet "*)
                    rest="${line#*inet }"
                    candidate="${rest%% *}"
                    if is_usable_local_ipv4 "$candidate"; then
                        printf '%s' "$candidate"
                        return 0
                    fi
                    ;;
            esac
        done <<EOF
$(ifconfig 2>/dev/null || true)
EOF
    fi

    printf '127.0.0.1'
}

# Read a single key from a .env file (last occurrence wins, outer quotes stripped).
env_get() {
    local env_path="$1"
    local target_key="$2"
    local default_val="${3:-}"
    local result="$default_val"
    local found=0
    if [ ! -f "$env_path" ]; then
        printf '%s' "$default_val"
        return 0
    fi
    local raw_line="" line="" key="" val=""
    while IFS= read -r raw_line || [ -n "$raw_line" ]; do
        line="$(trim "$raw_line")"
        case "$line" in
            ""|\#*) continue ;;
            *=*) ;;
            *) continue ;;
        esac
        key="$(trim "${line%%=*}")"
        if [ "$key" != "$target_key" ]; then
            continue
        fi
        val="$(trim "${line#*=}")"
        if [ "${#val}" -ge 2 ]; then
            case "$val" in
                \"*\")
                    if [ "${val#\"}" != "$val" ] && [ "${val%\"}" != "$val" ]; then
                        val="${val#\"}"
                        val="${val%\"}"
                    fi
                    ;;
                \'*\')
                    if [ "${val#\'}" != "$val" ] && [ "${val%\'}" != "$val" ]; then
                        val="${val#\'}"
                        val="${val%\'}"
                    fi
                    ;;
            esac
        fi
        result="$val"
        found=1
    done < "$env_path"
    if [ "$found" -eq 1 ]; then
        printf '%s' "$result"
    else
        printf '%s' "$default_val"
    fi
}

# Render updated .env content into global ENV_RENDERED.
# Arguments: env_path upd_count [key val]... rem_count [rem_key]...
render_updated_env() {
    local env_path="$1"
    shift
    local upd_count="$1"
    shift
    local upd_keys=()
    local upd_vals=()
    local upd_done=()
    local i=0
    while [ "$i" -lt "$upd_count" ]; do
        upd_keys+=("$1")
        upd_vals+=("$2")
        upd_done+=(0)
        shift 2
        i=$((i + 1))
    done
    local rem_count="$1"
    shift
    local rem_keys=()
    i=0
    while [ "$i" -lt "$rem_count" ]; do
        local rk="$1"
        shift
        # Remove only if not also being updated
        local in_upd=0
        local j=0
        while [ "$j" -lt "$upd_count" ]; do
            if [ "${upd_keys[$j]}" = "$rk" ]; then
                in_upd=1
                break
            fi
            j=$((j + 1))
        done
        if [ "$in_upd" -eq 0 ]; then
            rem_keys+=("$rk")
        fi
        i=$((i + 1))
    done

    local out=""
    local has_lines=0
    if [ -f "$env_path" ]; then
        local raw_line="" stripped="" key=""
        while IFS= read -r raw_line || [ -n "$raw_line" ]; do
            raw_line="${raw_line%$'\r'}"
            stripped="$(trim "$raw_line")"
            if [ -n "$stripped" ] && [[ "$stripped" != \#* ]] && [[ "$stripped" == *=* ]]; then
                key="$(trim "${stripped%%=*}")"
                # Check removals
                local skip=0
                if [ "${#rem_keys[@]}" -gt 0 ]; then
                    local rk_item
                    for rk_item in "${rem_keys[@]}"; do
                        if [ "$key" = "$rk_item" ]; then
                            skip=1
                            break
                        fi
                    done
                fi
                if [ "$skip" -eq 1 ]; then
                    continue
                fi
                # Check updates
                local matched=0
                local j=0
                while [ "$j" -lt "$upd_count" ]; do
                    if [ "${upd_keys[$j]}" = "$key" ]; then
                        matched=1
                        if [ "${upd_done[$j]}" -eq 0 ]; then
                            out="${out}${key}=${upd_vals[$j]}"$'\n'
                            has_lines=1
                            upd_done[$j]=1
                        fi
                        break
                    fi
                    j=$((j + 1))
                done
                if [ "$matched" -eq 1 ]; then
                    continue
                fi
            fi
            out="${out}${raw_line}"$'\n'
            has_lines=1
        done < "$env_path"
    fi

    local j=0
    while [ "$j" -lt "$upd_count" ]; do
        if [ "${upd_done[$j]}" -eq 0 ]; then
            out="${out}${upd_keys[$j]}=${upd_vals[$j]}"$'\n'
            has_lines=1
        fi
        j=$((j + 1))
    done

    if [ "$has_lines" -eq 1 ]; then
        ENV_RENDERED="$out"
    else
        ENV_RENDERED=""
    fi
}

write_file_atomic() {
    local target="$1"
    local content="$2"
    local tmp_path="${target}.tmp.$$"
    printf '%s' "$content" > "$tmp_path"
    mv -f -- "$tmp_path" "$target"
}

detect_mode() {
    local env_path="$1"
    local compose_file
    compose_file="$(env_get "$env_path" "COMPOSE_FILE" "$DEFAULT_COMPOSE_FILE")"
    [ -z "$compose_file" ] && compose_file="$DEFAULT_COMPOSE_FILE"
    local normalized="${compose_file//;/:}"
    local rest="$normalized" part=""
    local is_host=0 is_bridge=0
    while :; do
        if [[ "$rest" == *:* ]]; then
            part="${rest%%:*}"
            rest="${rest#*:}"
        else
            part="$rest"
            rest=""
        fi
        part="$(trim "$part")"
        if [ "$part" = "$HOST_COMPOSE_FILE" ]; then
            is_host=1
        elif [ "$part" = "$OVERRIDE_FILENAME" ]; then
            is_bridge=1
        fi
        [ -z "$rest" ] && break
    done
    if [ "$is_host" -eq 1 ]; then
        printf 'Multi-switch (host)'
    elif [ "$is_bridge" -eq 1 ]; then
        printf 'Multi-switch (bridge)'
    else
        printf 'Single switch'
    fi
}

resolve_host_path() {
    local raw="$1"
    while [[ "$raw" == ./* ]]; do
        raw="${raw#./}"
    done
    case "$raw" in
        /*) printf '%s' "$raw" ;;
        .) printf '%s' "$REPO_ROOT" ;;
        *) printf '%s/%s' "$REPO_ROOT" "$raw" ;;
    esac
}

non_root_id() {
    local raw="$1"
    local fallback="$2"
    local text
    text="$(trim "$raw")"
    case "$text" in
        ""|*[!0-9]*) printf '%s' "$fallback"; return 0 ;;
    esac
    local stripped="${text#"${text%%[!0]*}"}"
    if [ -z "$stripped" ]; then
        printf '%s' "$fallback"
        return 0
    fi
    printf '%s' "$stripped"
}

# Populates STORAGE_EXTRA_UID / STORAGE_EXTRA_GID.
# Args: dry_run (0|1) create_dirs (0|1) [override_uid] [override_gid]
compute_storage_and_uid() {
    local dry_run="$1"
    local create_dirs="$2"
    local override_uid="${3:-}"
    local override_gid="${4:-}"
    STORAGE_EXTRA_UID=""
    STORAGE_EXTRA_GID=""

    local env_path="${REPO_ROOT}/${ENV_FILENAME}"
    local data_raw key_raw
    data_raw="$(env_get "$env_path" "SWITCHLAB_DATA_DIR" "")"
    [ -z "$data_raw" ] && data_raw="${SWITCHLAB_DATA_DIR:-}"
    [ -z "$data_raw" ] && data_raw="$DEFAULT_DATA_DIR"

    key_raw="$(env_get "$env_path" "SWITCHLAB_KEY_DIR" "")"
    [ -z "$key_raw" ] && key_raw="${SWITCHLAB_KEY_DIR:-}"
    [ -z "$key_raw" ] && key_raw="$DEFAULT_KEY_DIR"

    local data_dir key_dir
    data_dir="$(resolve_host_path "$data_raw")"
    key_dir="$(resolve_host_path "$key_raw")"

    if [ "$dry_run" -eq 0 ] && [ "$create_dirs" -eq 1 ]; then
        mkdir -p -- "$data_dir" "$key_dir"
        chmod 700 -- "$key_dir"
    fi

    local host_uid host_gid
    host_uid="$(id -u)"
    host_gid="$(id -g)"

    local existing_uid existing_gid
    if [ -n "$override_uid" ]; then
        existing_uid="$override_uid"
    else
        existing_uid="$(trim "$(env_get "$env_path" "SWITCHLAB_UID" "")")"
        [ -z "$existing_uid" ] && existing_uid="$(trim "${SWITCHLAB_UID:-}")"
    fi
    if [ -n "$override_gid" ]; then
        existing_gid="$override_gid"
    else
        existing_gid="$(trim "$(env_get "$env_path" "SWITCHLAB_GID" "")")"
        [ -z "$existing_gid" ] && existing_gid="$(trim "${SWITCHLAB_GID:-}")"
    fi

    if [ "$host_uid" -ne 0 ]; then
        if [ -z "$existing_uid" ]; then
            STORAGE_EXTRA_UID="$host_uid"
        fi
        if [ -z "$existing_gid" ]; then
            STORAGE_EXTRA_GID="$host_gid"
        fi
        return 0
    fi

    # Never run the container as root; keep a non-root UID:GID (default 10001:10001).
    local target_uid target_gid
    target_uid="$(non_root_id "$existing_uid" "$DEFAULT_CONTAINER_UID")"
    target_gid="$(non_root_id "$existing_gid" "$DEFAULT_CONTAINER_GID")"
    if [ "$dry_run" -eq 0 ] && [ "$create_dirs" -eq 1 ]; then
        chown "${target_uid}:${target_gid}" -- "$data_dir" "$key_dir"
        chmod 700 -- "$key_dir"
    fi
    if [ "$existing_uid" != "$target_uid" ]; then
        STORAGE_EXTRA_UID="$target_uid"
    fi
    if [ "$existing_gid" != "$target_gid" ]; then
        STORAGE_EXTRA_GID="$target_gid"
    fi
}

compute_setup_uid_changes() {
    local env_path="$1"
    SETUP_UID_VAL=""
    SETUP_GID_VAL=""
    SETUP_REM_UID=0
    SETUP_REM_GID=0

    local host_uid host_gid
    host_uid="$(id -u)"
    host_gid="$(id -g)"
    if [ "$host_uid" -ne 0 ]; then
        SETUP_UID_VAL="$host_uid"
        SETUP_GID_VAL="$host_gid"
        return 0
    fi

    local cur_uid cur_gid
    cur_uid="$(trim "$(env_get "$env_path" "SWITCHLAB_UID" "")")"
    cur_gid="$(trim "$(env_get "$env_path" "SWITCHLAB_GID" "")")"
    if [ "$cur_uid" = "0" ]; then
        SETUP_REM_UID=1
    fi
    if [ "$cur_gid" = "0" ]; then
        SETUP_REM_GID=1
    fi
}

run_compose() {
    if ! command -v docker >/dev/null 2>&1; then
        die_runtime "'docker' was not found in PATH."
    fi
    STORAGE_EXTRA_UID=""
    STORAGE_EXTRA_GID=""
    if [ "$#" -gt 0 ] && [ "$1" = "up" ]; then
        compute_storage_and_uid 0 1
    fi
    local rc=0
    (
        cd -- "$REPO_ROOT"
        if [ -n "$STORAGE_EXTRA_UID" ]; then
            export SWITCHLAB_UID="$STORAGE_EXTRA_UID"
        fi
        if [ -n "$STORAGE_EXTRA_GID" ]; then
            export SWITCHLAB_GID="$STORAGE_EXTRA_GID"
        fi
        docker compose "$@"
    ) || rc=$?
    return "$rc"
}

build_bridge_mappings() {
    local bind="$1"
    local mode="$2" # "ips" or "count"
    local count="$3"
    local base_snmp_port="$4"
    local base_coa_port="$5"

    MAP_INDEX=()
    MAP_HOST_IP=()
    MAP_HOST_SNMP=()
    MAP_CONT_SNMP=()
    MAP_HOST_COA=()
    MAP_CONT_COA=()
    MAP_MGMT_IP=()
    MAP_USES_BASE=()

    # compose.yaml always binds container UDP 161 and 3799 on SWITCHLAB_BIND_ADDRESS.
    local used_container_udp=" 161 3799 "

    if [ "$mode" = "ips" ]; then
        local offset=0
        local idx=1
        local ip=""
        for ip in "${PARSED_IPS[@]}"; do
            if [ "$ip" = "$bind" ]; then
                MAP_INDEX+=("$idx")
                MAP_HOST_IP+=("$ip")
                MAP_HOST_SNMP+=(161)
                MAP_CONT_SNMP+=(161)
                MAP_HOST_COA+=(3799)
                MAP_CONT_COA+=(3799)
                MAP_MGMT_IP+=("$ip")
                MAP_USES_BASE+=(1)
            else
                local c_snmp c_coa
                c_snmp="$(validate_port "$((base_snmp_port + offset))" "SNMP container port")"
                c_coa="$(validate_port "$((base_coa_port + offset))" "CoA container port")"
                if [ "$c_snmp" -eq "$c_coa" ] \
                    || [[ "$used_container_udp" == *" ${c_snmp} "* ]] \
                    || [[ "$used_container_udp" == *" ${c_coa} "* ]]; then
                    die_usage "Container UDP port collision (${c_snmp}/${c_coa}); adjust --base-snmp-port or --base-coa-port."
                fi
                used_container_udp="${used_container_udp}${c_snmp} ${c_coa} "
                MAP_INDEX+=("$idx")
                MAP_HOST_IP+=("$ip")
                MAP_HOST_SNMP+=(161)
                MAP_CONT_SNMP+=("$c_snmp")
                MAP_HOST_COA+=(3799)
                MAP_CONT_COA+=("$c_coa")
                MAP_MGMT_IP+=("$ip")
                MAP_USES_BASE+=(0)
                offset=$((offset + 1))
            fi
            idx=$((idx + 1))
        done
        return 0
    fi

    case "$count" in
        ""|*[!0-9]*) die_usage "Invalid switch count: '${count}'" ;;
    esac
    local stripped_count="${count#"${count%%[!0]*}"}"
    [ -z "$stripped_count" ] && stripped_count="0"
    if [ "${#stripped_count}" -gt 5 ] || [ "$((10#$stripped_count))" -lt 1 ]; then
        die_usage "Switch count must be at least 1."
    fi
    local num=$((10#$stripped_count))

    local used_host_udp=" "
    local idx=0
    while [ "$idx" -lt "$num" ]; do
        local host_snmp host_coa
        host_snmp="$(validate_port "$((base_snmp_port + idx))" "SNMP port")"
        host_coa="$(validate_port "$((base_coa_port + idx))" "CoA port")"
        if [ "$host_snmp" -eq "$host_coa" ] \
            || [[ "$used_host_udp" == *" ${host_snmp} "* ]] \
            || [[ "$used_host_udp" == *" ${host_coa} "* ]]; then
            die_usage "Host UDP port collision (${host_snmp}/${host_coa}); adjust --base-snmp-port or --base-coa-port."
        fi
        used_host_udp="${used_host_udp}${host_snmp} ${host_coa} "

        if [ "$idx" -eq 0 ]; then
            MAP_INDEX+=(1)
            MAP_HOST_IP+=("$bind")
            MAP_HOST_SNMP+=("$host_snmp")
            MAP_CONT_SNMP+=(161)
            MAP_HOST_COA+=("$host_coa")
            MAP_CONT_COA+=(3799)
            MAP_MGMT_IP+=("$bind")
            MAP_USES_BASE+=(1)
        else
            if [[ "$used_container_udp" == *" ${host_snmp} "* ]] \
                || [[ "$used_container_udp" == *" ${host_coa} "* ]]; then
                die_usage "Container UDP port collision (${host_snmp}/${host_coa}); adjust --base-snmp-port or --base-coa-port."
            fi
            used_container_udp="${used_container_udp}${host_snmp} ${host_coa} "
            MAP_INDEX+=("$((idx + 1))")
            MAP_HOST_IP+=("$bind")
            MAP_HOST_SNMP+=("$host_snmp")
            MAP_CONT_SNMP+=("$host_snmp")
            MAP_HOST_COA+=("$host_coa")
            MAP_CONT_COA+=("$host_coa")
            MAP_MGMT_IP+=("$bind")
            MAP_USES_BASE+=(0)
        fi
        idx=$((idx + 1))
    done
}

render_bridge_override_yaml() {
    local use_bind_env="$1" # 1 or 0
    local out=""
    out="# Generated by switchlab setup-bridge (gitignored)."$'\n'
    out="${out}# Re-run \`./switchlab.sh setup\` or \`./switchlab.sh reset\` to update or remove."$'\n'
    out="${out}services:"$'\n'
    out="${out}  switchlab:"$'\n'
    out="${out}    environment:"$'\n'
    out="${out}      SWITCHLAB_SNMP_LISTEN_PORT: \"\""$'\n'
    out="${out}      SWITCHLAB_COA_LISTEN_PORT: \"\""$'\n'

    local ports_block=""
    local n="${#MAP_INDEX[@]}"
    local i=0
    while [ "$i" -lt "$n" ]; do
        if [ "${MAP_USES_BASE[$i]}" -eq 0 ]; then
            local host_expr
            if [ "$use_bind_env" -eq 1 ]; then
                host_expr='${SWITCHLAB_BIND_ADDRESS:-127.0.0.1}'
            else
                host_expr="${MAP_HOST_IP[$i]}"
            fi
            ports_block="${ports_block}      - target: ${MAP_CONT_SNMP[$i]}"$'\n'
            ports_block="${ports_block}        published: \"${MAP_HOST_SNMP[$i]}\""$'\n'
            ports_block="${ports_block}        host_ip: \"${host_expr}\""$'\n'
            ports_block="${ports_block}        protocol: udp"$'\n'
            ports_block="${ports_block}      - target: ${MAP_CONT_COA[$i]}"$'\n'
            ports_block="${ports_block}        published: \"${MAP_HOST_COA[$i]}\""$'\n'
            ports_block="${ports_block}        host_ip: \"${host_expr}\""$'\n'
            ports_block="${ports_block}        protocol: udp"$'\n'
        fi
        i=$((i + 1))
    done

    if [ -n "$ports_block" ]; then
        out="${out}    ports:"$'\n'
        out="${out}${ports_block}"
    fi
    printf '%s' "$out"
}

print_bridge_cheat_sheet() {
    local bind="$1"
    local http_port="$2"
    printf 'UI: http://%s:%s\n' "$bind" "$http_port"
    printf 'Topology switch settings (SNMP / CoA):\n'
    printf '  %-8s %-22s %-11s %-13s %-10s %s\n' \
        "Switch" "Host SNMP" "Listen IP" "Listen Port" "CoA Port" "Management IP"
    local n="${#MAP_INDEX[@]}"
    local i=0
    while [ "$i" -lt "$n" ]; do
        local host_snmp="${MAP_HOST_IP[$i]}:${MAP_HOST_SNMP[$i]}"
        printf '  %-8s %-22s %-11s %-13s %-10s %s\n' \
            "sw${MAP_INDEX[$i]}" "$host_snmp" "0.0.0.0" "${MAP_CONT_SNMP[$i]}" \
            "${MAP_CONT_COA[$i]}" "${MAP_MGMT_IP[$i]}"
        i=$((i + 1))
    done
}

print_host_network_guide() {
    local bind="$1"
    local http_port="$2"
    local iface="$3"
    printf 'UI: http://%s:%s\n' "$bind" "$http_port"
    printf 'Host UDP 161 sysctl (allows non-root container user to bind UDP 161):\n'
    printf "  echo 'net.ipv4.ip_unprivileged_port_start=161' | sudo tee /etc/sysctl.d/99-switchlab.conf\n"
    printf '  sudo sysctl --system\n'
    if [ -n "$iface" ] && [ "${#PARSED_IPS[@]}" -gt 0 ]; then
        printf 'Temporary secondary IPs on %s:\n' "$iface"
        local cidr=""
        for cidr in "${PARSED_IPS[@]}"; do
            printf '  sudo ip addr add %s dev %s\n' "$cidr" "$iface"
        done
        printf 'Persistent Debian snippet (/etc/network/interfaces.d/switchlab-ips):\n'
        for cidr in "${PARSED_IPS[@]}"; do
            printf '  iface %s inet static\n' "$iface"
            printf '      address %s\n' "$cidr"
        done
        printf 'Topology switch settings (UDP 161 on each IP):\n'
        local idx=1
        for cidr in "${PARSED_IPS[@]}"; do
            local ip_only="${cidr%%/*}"
            printf '  sw%-6s Listen: %s:161   Management IP: %s\n' "$idx" "$ip_only" "$ip_only"
            idx=$((idx + 1))
        done
    fi
}

apply_host_network() {
    local iface="$1"
    local os_name
    os_name="$(uname -s 2>/dev/null || true)"
    if [ "$os_name" != "Linux" ]; then
        die_runtime "--apply-host is only supported on Linux."
    fi
    if ! command -v sudo >/dev/null 2>&1; then
        die_runtime "'sudo' was not found in PATH."
    fi
    local rc=0
    (cd -- "$REPO_ROOT" && sudo sysctl -w net.ipv4.ip_unprivileged_port_start=161) || rc=$?
    if [ "$rc" -ne 0 ]; then
        return "$rc"
    fi
    if [ -n "$iface" ] && [ "${#PARSED_IPS[@]}" -gt 0 ]; then
        local cidr=""
        for cidr in "${PARSED_IPS[@]}"; do
            (cd -- "$REPO_ROOT" && sudo ip addr replace "$cidr" dev "$iface") || rc=$?
            if [ "$rc" -ne 0 ]; then
                return "$rc"
            fi
        done
    fi
    return 0
}

do_setup_single() {
    local bind="$1"
    local http_port="$2"
    local restart="$3"
    local dry_run="$4"
    local up="$5"

    bind="$(validate_ipv4 "$bind" "bind address")"
    http_port="$(validate_port "$http_port" "HTTP port")"
    restart="$(validate_restart "$restart")"

    local env_path="${REPO_ROOT}/${ENV_FILENAME}"
    local override_path="${REPO_ROOT}/${OVERRIDE_FILENAME}"
    compute_setup_uid_changes "$env_path"

    local upd_args=(
        "COMPOSE_PATH_SEPARATOR" ":"
        "COMPOSE_FILE" "$DEFAULT_COMPOSE_FILE"
        "SWITCHLAB_BIND_ADDRESS" "$bind"
        "SWITCHLAB_HTTP_PORT" "$http_port"
        "SWITCHLAB_RESTART" "$restart"
    )
    local upd_count=5
    if [ -n "$SETUP_UID_VAL" ]; then
        upd_args+=("SWITCHLAB_UID" "$SETUP_UID_VAL" "SWITCHLAB_GID" "$SETUP_GID_VAL")
        upd_count=7
    fi

    local rem_args=("SWITCHLAB_SNMP_PORT" "SWITCHLAB_COA_PORT")
    if [ "$SETUP_REM_UID" -eq 1 ]; then
        rem_args+=("SWITCHLAB_UID")
    fi
    if [ "$SETUP_REM_GID" -eq 1 ]; then
        rem_args+=("SWITCHLAB_GID")
    fi

    render_updated_env "$env_path" "$upd_count" "${upd_args[@]}" "${#rem_args[@]}" "${rem_args[@]}"
    if [ "$dry_run" -eq 0 ]; then
        write_file_atomic "$env_path" "$ENV_RENDERED"
    fi
    compute_storage_and_uid "$dry_run" 1 "$SETUP_UID_VAL" "$SETUP_GID_VAL"
    if [ "$dry_run" -eq 0 ] && [ -f "$override_path" ]; then
        rm -f -- "$override_path"
    fi

    if [ "$dry_run" -eq 1 ]; then
        printf '[dry-run] .env:\n'
        printf '%s' "$ENV_RENDERED"
        if [ -f "$override_path" ]; then
            printf '[dry-run] Would remove %s\n' "$OVERRIDE_FILENAME"
        fi
        return 0
    fi

    printf 'Configured Single switch -> http://%s:%s (restart=%s)\n' "$bind" "$http_port" "$restart"
    if [ "$up" -eq 1 ]; then
        run_compose up --build -d
        return $?
    fi
    return 0
}

do_setup_host() {
    local bind="$1"
    local http_port="$2"
    local restart="$3"
    local iface="$4"
    local apply_host="$5"
    local dry_run="$6"
    local up="$7"

    bind="$(validate_ipv4 "$bind" "bind address")"
    http_port="$(validate_port "$http_port" "HTTP port")"
    restart="$(validate_restart "$restart")"
    if [ "${#PARSED_IPS[@]}" -gt 0 ] && [ -z "$iface" ]; then
        die_usage "--iface is required when --ips is specified."
    fi

    local env_path="${REPO_ROOT}/${ENV_FILENAME}"
    local override_path="${REPO_ROOT}/${OVERRIDE_FILENAME}"
    compute_setup_uid_changes "$env_path"

    local upd_args=(
        "COMPOSE_PATH_SEPARATOR" ":"
        "COMPOSE_FILE" "$HOST_COMPOSE_FILE"
        "SWITCHLAB_BIND_ADDRESS" "$bind"
        "SWITCHLAB_HTTP_PORT" "$http_port"
        "SWITCHLAB_RESTART" "$restart"
    )
    local upd_count=5
    if [ -n "$SETUP_UID_VAL" ]; then
        upd_args+=("SWITCHLAB_UID" "$SETUP_UID_VAL" "SWITCHLAB_GID" "$SETUP_GID_VAL")
        upd_count=7
    fi

    local rem_args=("SWITCHLAB_SNMP_PORT" "SWITCHLAB_COA_PORT")
    if [ "$SETUP_REM_UID" -eq 1 ]; then
        rem_args+=("SWITCHLAB_UID")
    fi
    if [ "$SETUP_REM_GID" -eq 1 ]; then
        rem_args+=("SWITCHLAB_GID")
    fi

    render_updated_env "$env_path" "$upd_count" "${upd_args[@]}" "${#rem_args[@]}" "${rem_args[@]}"
    if [ "$dry_run" -eq 0 ]; then
        write_file_atomic "$env_path" "$ENV_RENDERED"
    fi
    compute_storage_and_uid "$dry_run" 1 "$SETUP_UID_VAL" "$SETUP_GID_VAL"
    if [ "$dry_run" -eq 0 ] && [ -f "$override_path" ]; then
        rm -f -- "$override_path"
    fi

    if [ "$dry_run" -eq 1 ]; then
        printf '[dry-run] .env:\n'
        printf '%s' "$ENV_RENDERED"
        if [ -f "$override_path" ]; then
            printf '[dry-run] Would remove %s\n' "$OVERRIDE_FILENAME"
        fi
        print_host_network_guide "$bind" "$http_port" "$iface"
        if [ "$apply_host" -eq 1 ]; then
            printf '[dry-run] Would apply host sysctl/IPs via sudo.\n'
        fi
        return 0
    fi

    printf 'Configured Multi-switch (host) -> %s\n' "$HOST_COMPOSE_FILE"
    print_host_network_guide "$bind" "$http_port" "$iface"

    if [ "$apply_host" -eq 1 ]; then
        local rc=0
        apply_host_network "$iface" || rc=$?
        if [ "$rc" -ne 0 ]; then
            return "$rc"
        fi
    fi

    if [ "$up" -eq 1 ]; then
        run_compose up --build -d
        return $?
    fi
    return 0
}

do_setup_bridge() {
    local bind="$1"
    local http_port="$2"
    local restart="$3"
    local has_ips="$4"
    local has_count="$5"
    local count="$6"
    local base_snmp_port="$7"
    local base_coa_port="$8"
    local dry_run="$9"
    local up="${10}"

    bind="$(validate_ipv4 "$bind" "bind address")"
    http_port="$(validate_port "$http_port" "HTTP port")"
    restart="$(validate_restart "$restart")"
    base_snmp_port="$(validate_port "$base_snmp_port" "base SNMP port")"
    base_coa_port="$(validate_port "$base_coa_port" "base CoA port")"

    if [ "$has_ips" -eq 1 ] && [ "$has_count" -eq 1 ]; then
        die_usage "Specify either --ips or --count, not both."
    fi
    if [ "$has_ips" -eq 0 ] && [ "$has_count" -eq 0 ]; then
        die_usage "Specify either --ips or --count."
    fi

    local mode="count"
    local use_bind_env=1
    local env_snmp_port="$base_snmp_port"
    local env_coa_port="$base_coa_port"
    if [ "$has_ips" -eq 1 ]; then
        mode="ips"
        use_bind_env=0
        env_snmp_port="161"
        env_coa_port="3799"
    fi

    build_bridge_mappings "$bind" "$mode" "$count" "$base_snmp_port" "$base_coa_port"
    local override_yaml
    override_yaml="$(render_bridge_override_yaml "$use_bind_env")"

    local env_path="${REPO_ROOT}/${ENV_FILENAME}"
    local override_path="${REPO_ROOT}/${OVERRIDE_FILENAME}"
    compute_setup_uid_changes "$env_path"

    local upd_args=(
        "COMPOSE_PATH_SEPARATOR" ":"
        "COMPOSE_FILE" "$BRIDGE_COMPOSE_FILE"
        "SWITCHLAB_BIND_ADDRESS" "$bind"
        "SWITCHLAB_HTTP_PORT" "$http_port"
        "SWITCHLAB_SNMP_PORT" "$env_snmp_port"
        "SWITCHLAB_COA_PORT" "$env_coa_port"
        "SWITCHLAB_RESTART" "$restart"
    )
    local upd_count=7
    if [ -n "$SETUP_UID_VAL" ]; then
        upd_args+=("SWITCHLAB_UID" "$SETUP_UID_VAL" "SWITCHLAB_GID" "$SETUP_GID_VAL")
        upd_count=9
    fi

    local rem_args=()
    if [ "$SETUP_REM_UID" -eq 1 ]; then
        rem_args+=("SWITCHLAB_UID")
    fi
    if [ "$SETUP_REM_GID" -eq 1 ]; then
        rem_args+=("SWITCHLAB_GID")
    fi

    if [ "${#rem_args[@]}" -gt 0 ]; then
        render_updated_env "$env_path" "$upd_count" "${upd_args[@]}" "${#rem_args[@]}" "${rem_args[@]}"
    else
        render_updated_env "$env_path" "$upd_count" "${upd_args[@]}" 0
    fi

    if [ "$dry_run" -eq 0 ]; then
        write_file_atomic "$env_path" "$ENV_RENDERED"
    fi
    compute_storage_and_uid "$dry_run" 1 "$SETUP_UID_VAL" "$SETUP_GID_VAL"
    if [ "$dry_run" -eq 0 ]; then
        write_file_atomic "$override_path" "$override_yaml"
    fi

    if [ "$dry_run" -eq 1 ]; then
        printf '[dry-run] .env:\n'
        printf '%s' "$ENV_RENDERED"
        printf '[dry-run] %s:\n' "$OVERRIDE_FILENAME"
        printf '%s' "$override_yaml"
        print_bridge_cheat_sheet "$bind" "$http_port"
        return 0
    fi

    printf 'Configured Multi-switch (bridge) -> %s\n' "$BRIDGE_COMPOSE_FILE"
    print_bridge_cheat_sheet "$bind" "$http_port"
    if [ "$up" -eq 1 ]; then
        run_compose up --build -d
        return $?
    fi
    return 0
}

do_reset() {
    local dry_run="$1"
    local env_path="${REPO_ROOT}/${ENV_FILENAME}"
    local override_path="${REPO_ROOT}/${OVERRIDE_FILENAME}"
    local changed=0

    if [ -f "$env_path" ]; then
        render_updated_env "$env_path" 2 \
            "COMPOSE_PATH_SEPARATOR" ":" \
            "COMPOSE_FILE" "$DEFAULT_COMPOSE_FILE" \
            2 "SWITCHLAB_SNMP_PORT" "SWITCHLAB_COA_PORT"
        changed=1
        if [ "$dry_run" -eq 1 ]; then
            printf '[dry-run] .env:\n'
            printf '%s' "$ENV_RENDERED"
        else
            write_file_atomic "$env_path" "$ENV_RENDERED"
        fi
    fi

    if [ -f "$override_path" ]; then
        changed=1
        if [ "$dry_run" -eq 1 ]; then
            printf '[dry-run] Would remove %s\n' "$OVERRIDE_FILENAME"
        else
            rm -f -- "$override_path"
        fi
    fi

    if [ "$dry_run" -eq 0 ]; then
        if [ "$changed" -eq 1 ]; then
            printf 'Reset to default single-switch profile (compose.yaml).\n'
        else
            printf 'Already using default single-switch profile.\n'
        fi
    fi
    return 0
}

resolve_default_db_path() {
    local env_path="${REPO_ROOT}/${ENV_FILENAME}"
    local data_raw
    data_raw="$(env_get "$env_path" "SWITCHLAB_DATA_DIR" "")"
    [ -z "$data_raw" ] && data_raw="${SWITCHLAB_DATA_DIR:-}"
    [ -z "$data_raw" ] && data_raw="$DEFAULT_DATA_DIR"
    printf '%s/switch.db' "$(resolve_host_path "$data_raw")"
}

canonical_file_id() {
    local path="$1"
    local dir base abs_dir
    dir="$(dirname -- "$path")"
    base="$(basename -- "$path")"
    abs_dir="$(CDPATH='' cd -- "$dir" 2>/dev/null && pwd -P)" || return 1
    printf '%s/%s' "$abs_dir" "$base"
}

RESET_PW_PY="$(cat <<'PYEOF'
import sqlite3, sys
db, display = sys.argv[1], sys.argv[2]
try:
    conn = sqlite3.connect(db, timeout=5.0)
    try:
        if not conn.execute('SELECT 1 FROM sqlite_master WHERE type = ? AND name = ?', ('table', 'kv')).fetchone():
            sys.stderr.write('Error: ' + display + ' does not contain a Switch Lab kv table.\n')
            raise SystemExit(1)
        with conn:
            removed = conn.execute('DELETE FROM kv WHERE key = ?', ('admin_hash',)).rowcount
    finally:
        conn.close()
except (sqlite3.Error, OSError) as exc:
    sys.stderr.write('Error: could not update ' + display + ': ' + str(exc) + ' (check file permissions or stop Switch Lab and retry).\n')
    raise SystemExit(1)
if removed:
    print('Cleared administrator password in ' + display + ' (switch configuration preserved).')
    print('Open the Switch Lab UI to set a new administrator password.')
else:
    print('No administrator password was set in ' + display + ' (first-run setup is already active).')
PYEOF
)"

do_reset_password() {
    local db_override="$1"
    local dry_run="$2"

    local default_db target
    default_db="$(resolve_default_db_path)"
    if [ -n "$db_override" ]; then
        target="$(resolve_host_path "$db_override")"
    else
        target="$default_db"
    fi

    if [ ! -f "$target" ]; then
        die_runtime "Switch Lab database not found at ${target}."
    fi

    if [ "$dry_run" -eq 1 ]; then
        printf "[dry-run] Would clear kv['admin_hash'] in %s (keeping all switch configuration).\n" "$target"
        return 0
    fi

    if ! command -v docker >/dev/null 2>&1; then
        die_runtime "'docker' was not found in PATH."
    fi

    local abs_target abs_default=""
    abs_target="$(canonical_file_id "$target")" || die_runtime "Switch Lab database directory not accessible for ${target}."
    if [ -d "$(dirname -- "$default_db")" ]; then
        abs_default="$(canonical_file_id "$default_db" || true)"
    fi

    local use_default_mount=0
    if [ -z "$db_override" ] || { [ -n "$abs_default" ] && [ "$abs_target" = "$abs_default" ]; }; then
        use_default_mount=1
    fi

    local rc=0
    if [ "$use_default_mount" -eq 1 ]; then
        local running_id=""
        running_id="$(trim "$(cd -- "$REPO_ROOT" && docker compose ps --status running -q switchlab 2>/dev/null || true)")"
        if [ -n "$running_id" ]; then
            (
                cd -- "$REPO_ROOT"
                printf '%s\n' "$RESET_PW_PY" | docker compose exec -T switchlab python - /data/switch.db "$target"
            ) || rc=$?
            return "$rc"
        fi

        compute_storage_and_uid 0 0
        (
            cd -- "$REPO_ROOT"
            if [ -n "$STORAGE_EXTRA_UID" ]; then
                export SWITCHLAB_UID="$STORAGE_EXTRA_UID"
            fi
            if [ -n "$STORAGE_EXTRA_GID" ]; then
                export SWITCHLAB_GID="$STORAGE_EXTRA_GID"
            fi
            printf '%s\n' "$RESET_PW_PY" | docker compose run --rm -T --no-deps --entrypoint python switchlab - /data/switch.db "$target"
        ) || rc=$?
        return "$rc"
    fi

    # Custom --db path: bind-mount its parent directory so SQLite WAL/SHM files work cleanly.
    local db_dir db_base
    db_dir="$(dirname -- "$abs_target")"
    db_base="$(basename -- "$abs_target")"
    compute_storage_and_uid 0 0
    (
        cd -- "$REPO_ROOT"
        if [ -n "$STORAGE_EXTRA_UID" ]; then
            export SWITCHLAB_UID="$STORAGE_EXTRA_UID"
        fi
        if [ -n "$STORAGE_EXTRA_GID" ]; then
            export SWITCHLAB_GID="$STORAGE_EXTRA_GID"
        fi
        printf '%s\n' "$RESET_PW_PY" | docker compose run --rm -T --no-deps -v "${db_dir}:/reset-db" --entrypoint python switchlab - "/reset-db/${db_base}" "$target"
    ) || rc=$?
    return "$rc"
}

do_update() {
    local force="$1"

    if [ ! -d "$REPO_ROOT" ]; then
        die_runtime "repository directory not found: ${REPO_ROOT}."
    fi

    if ! command -v git >/dev/null 2>&1; then
        die_runtime "'git' was not found in PATH. Install Git to use update."
    fi

    local toplevel="" top_rc=0
    toplevel="$(git -C "$REPO_ROOT" rev-parse --show-toplevel 2>/dev/null)" || top_rc=$?
    toplevel="$(trim "$toplevel")"
    if [ "$top_rc" -ne 0 ] || [ -z "$toplevel" ]; then
        local detail=""
        detail="$(trim "$(git -C "$REPO_ROOT" rev-parse --show-toplevel 2>&1 >/dev/null || true)")"
        if [ -n "$detail" ]; then
            die_runtime "${REPO_ROOT} is not a Git repository (${detail})."
        else
            die_runtime "${REPO_ROOT} is not a Git repository."
        fi
    fi

    local abs_repo abs_top
    abs_repo="$(CDPATH='' cd -- "$REPO_ROOT" && pwd -P)"
    abs_top="$(CDPATH='' cd -- "$toplevel" 2>/dev/null && pwd -P)" || abs_top="$toplevel"
    if [ "$abs_top" != "$abs_repo" ]; then
        die_runtime "${REPO_ROOT} is not the root of a Git checkout (found ${toplevel})."
    fi

    local status_out="" status_rc=0
    status_out="$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no 2>/dev/null)" || status_rc=$?
    if [ "$status_rc" -ne 0 ]; then
        local detail=""
        detail="$(trim "$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no 2>&1 >/dev/null || true)")"
        if [ -n "$detail" ]; then
            die_runtime "could not check Git working tree status: ${detail}."
        else
            die_runtime "could not check Git working tree status."
        fi
    fi

    local has_dirty=0 line=""
    if [ -n "$status_out" ]; then
        while IFS= read -r line; do
            if [ -n "$(trim "$line")" ]; then
                if [ "$has_dirty" -eq 0 ]; then
                    printf 'Error: tracked files have uncommitted local modifications; refusing to update:\n' >&2
                    has_dirty=1
                fi
                printf '  %s\n' "$line" >&2
            fi
        done <<EOF
$status_out
EOF
    fi
    if [ "$has_dirty" -eq 1 ]; then
        printf 'Commit, stash (`git stash`), or discard your local changes and retry.\n' >&2
        return 1
    fi

    local before=""
    before="$(trim "$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)")"

    printf 'Pulling latest changes (git pull --ff-only)...\n'
    local pull_rc=0
    (cd -- "$REPO_ROOT" && git pull --ff-only) || pull_rc=$?
    if [ "$pull_rc" -ne 0 ]; then
        printf "Error: 'git pull --ff-only' failed (exit code %s). Check your branch's upstream tracking, network access, or reconcile diverged local commits manually.\n" "$pull_rc" >&2
        return "$pull_rc"
    fi

    local after=""
    after="$(trim "$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)")"
    if [ "$force" -eq 0 ] && [ -n "$before" ] && [ -n "$after" ] && [ "$before" = "$after" ]; then
        printf 'Already up to date (%s); skipping rebuild.\n' "${after:0:7}"
        return 0
    fi

    printf 'Rebuilding and restarting Switch Lab...\n'
    local fresh_script="${REPO_ROOT}/switchlab.sh"
    if [ -x "$fresh_script" ]; then
        exec "$fresh_script" rebuild
    fi
    exec bash "$fresh_script" rebuild
}

# Interactive prompt helpers
PROMPT_REPLY=""

prompt_line() {
    local prompt="$1"
    local default_val="${2:-}"
    local suffix=""
    if [ -n "$default_val" ]; then
        suffix=" [${default_val}]"
    fi
    printf '%s%s: ' "$prompt" "$suffix"
    local raw=""
    if ! IFS= read -r raw && [ -z "$raw" ]; then
        printf '\n'
        exit 0
    fi
    raw="$(trim "$raw")"
    if [ -n "$raw" ]; then
        PROMPT_REPLY="$raw"
    else
        PROMPT_REPLY="$default_val"
    fi
}

prompt_yes_no() {
    local prompt="$1"
    local default_yes="$2" # 1 or 0
    local hint="y/N"
    if [ "$default_yes" -eq 1 ]; then
        hint="Y/n"
    fi
    printf '%s [%s]: ' "$prompt" "$hint"
    local raw=""
    if ! IFS= read -r raw && [ -z "$raw" ]; then
        printf '\n'
        exit 0
    fi
    raw="$(trim "$raw")"
    if [ -z "$raw" ]; then
        return $((1 - default_yes))
    fi
    case "$raw" in
        [Yy]|[Yy][Ee][Ss]) return 0 ;;
        *) return 1 ;;
    esac
}

COMMON_BIND=""
COMMON_PORT=""
COMMON_RESTART=""

interactive_common_prompts() {
    local env_path="${REPO_ROOT}/${ENV_FILENAME}"
    local default_bind default_port default_restart
    default_bind="$(env_get "$env_path" "SWITCHLAB_BIND_ADDRESS" "")"
    [ -z "$default_bind" ] && default_bind="$(detect_local_ipv4)"
    default_port="$(env_get "$env_path" "SWITCHLAB_HTTP_PORT" "")"
    [ -z "$default_port" ] && default_port="8000"
    default_restart="$(env_get "$env_path" "SWITCHLAB_RESTART" "")"
    [ -z "$default_restart" ] && default_restart="no"

    prompt_line "UI bind address" "$default_bind"
    COMMON_BIND="$(validate_ipv4 "$PROMPT_REPLY" "bind address")"
    prompt_line "HTTP port" "$default_port"
    COMMON_PORT="$(validate_port "$PROMPT_REPLY" "HTTP port")"
    prompt_line "Restart policy (no / unless-stopped)" "$default_restart"
    COMMON_RESTART="$(validate_restart "$PROMPT_REPLY")"
}

interactive_setup_single() {
    interactive_common_prompts
    local rc=0
    do_setup_single "$COMMON_BIND" "$COMMON_PORT" "$COMMON_RESTART" 0 0 || rc=$?
    [ "$rc" -ne 0 ] && return "$rc"
    if prompt_yes_no "Start now?" 1; then
        run_compose up --build -d
        return $?
    fi
    return 0
}

interactive_setup_host() {
    interactive_common_prompts
    prompt_line "Secondary NIC (optional, e.g. ens192)" ""
    local iface="$PROMPT_REPLY"
    PARSED_IPS=()
    if [ -n "$iface" ]; then
        prompt_line "Switch IPs with prefix (comma-separated, e.g. 192.0.2.11/24,192.0.2.12/24)" ""
        if [ -n "$PROMPT_REPLY" ]; then
            parse_host_ips "$PROMPT_REPLY"
        fi
    fi
    local apply_host=0
    if prompt_yes_no "Apply host sysctl/IPs now via sudo?" 0; then
        apply_host=1
    fi
    local rc=0
    do_setup_host "$COMMON_BIND" "$COMMON_PORT" "$COMMON_RESTART" "$iface" "$apply_host" 0 0 || rc=$?
    [ "$rc" -ne 0 ] && return "$rc"
    if prompt_yes_no "Start now?" 1; then
        run_compose up --build -d
        return $?
    fi
    return 0
}

interactive_setup_bridge() {
    interactive_common_prompts
    prompt_line "Switch IPs (comma-separated) or switch count" "3"
    local spec="$PROMPT_REPLY"
    local has_ips=0 has_count=0 count=""
    PARSED_IPS=()
    case "$spec" in
        *[!0-9]*|"")
            has_ips=1
            parse_bridge_ips "$spec"
            ;;
        *)
            has_count=1
            count="$spec"
            ;;
    esac
    local rc=0
    do_setup_bridge "$COMMON_BIND" "$COMMON_PORT" "$COMMON_RESTART" "$has_ips" "$has_count" "$count" 1161 13799 0 0 || rc=$?
    [ "$rc" -ne 0 ] && return "$rc"
    if prompt_yes_no "Start now?" 1; then
        run_compose up --build -d
        return $?
    fi
    return 0
}

interactive_setup() {
    printf 'Mode:\n'
    printf '  1) Single switch\n'
    printf '  2) Multi-switch host network (Linux)\n'
    printf '  3) Multi-switch bridge\n'
    prompt_line "Choice" "1"
    case "$PROMPT_REPLY" in
        1) interactive_setup_single ;;
        2) interactive_setup_host ;;
        3) interactive_setup_bridge ;;
        *) die_usage "Unknown mode choice: '${PROMPT_REPLY}'" ;;
    esac
}

interactive_menu() {
    local env_path="${REPO_ROOT}/${ENV_FILENAME}"
    if [ ! -f "$env_path" ]; then
        printf 'Switch Lab (not configured)\n'
        printf '  1) Setup\n'
        printf '  2) Start\n'
        printf '  3) Update\n'
        printf '  0) Quit\n'
        prompt_line "Choice" "1"
        case "$PROMPT_REPLY" in
            1) interactive_setup ;;
            2) run_compose up --build -d ;;
            3) do_update 0 ;;
            0|q|quit) return 0 ;;
            *) die_usage "Unknown choice: '${PROMPT_REPLY}'" ;;
        esac
        return $?
    fi

    local mode bind http_port
    mode="$(detect_mode "$env_path")"
    bind="$(env_get "$env_path" "SWITCHLAB_BIND_ADDRESS" "127.0.0.1")"
    [ -z "$bind" ] && bind="127.0.0.1"
    http_port="$(env_get "$env_path" "SWITCHLAB_HTTP_PORT" "8000")"
    [ -z "$http_port" ] && http_port="8000"

    printf 'Switch Lab — %s (http://%s:%s)\n' "$mode" "$bind" "$http_port"
    printf '  1) Start\n'
    printf '  2) Rebuild\n'
    printf '  3) Update\n'
    printf '  4) Stop\n'
    printf '  5) Logs\n'
    printf '  6) Status\n'
    printf '  7) Setup\n'
    printf '  8) Reset config\n'
    printf '  9) Reset password\n'
    printf '  0) Quit\n'
    prompt_line "Choice" "1"
    case "$PROMPT_REPLY" in
        1) run_compose up -d ;;
        2) run_compose up --build -d ;;
        3) do_update 0 ;;
        4) run_compose stop ;;
        5) run_compose logs -f ;;
        6) run_compose ps ;;
        7) interactive_setup ;;
        8) do_reset 0 ;;
        9)
            if prompt_yes_no "Reset administrator password? (Switch configuration is kept)" 0; then
                do_reset_password "" 0
            else
                return 0
            fi
            ;;
        0|q|quit) return 0 ;;
        *) die_usage "Unknown choice: '${PROMPT_REPLY}'" ;;
    esac
}

print_help() {
    cat <<'EOF'
usage: switchlab [-h] [command] [options]

Switch Lab Docker launcher (run with no arguments for interactive menu).

commands:
  setup           Guided interactive setup
  setup-single    Configure single-switch mode (compose.yaml)
  setup-host      Configure Linux host-network multi-switch mode
  setup-bridge    Configure Docker bridge multi-switch mode
  up              Start Switch Lab (docker compose up -d)
  rebuild         Rebuild and start (docker compose up --build -d)
  update          Pull latest changes and rebuild if updated (git pull --ff-only)
  down            Stop and remove containers (docker compose down)
  stop            Stop containers (docker compose stop)
  restart         Restart containers (docker compose restart)
  status          Show container status (docker compose ps)
  logs            Show container logs (docker compose logs)
  reset           Reset .env to default single-switch compose.yaml
  reset-password  Clear administrator password hash in switch.db without wiping switch configuration

Run `./switchlab.sh <command> --help` for command-specific options.
EOF
}

print_subcommand_help() {
    case "$1" in
        setup)
            printf 'usage: switchlab setup\n\nGuided interactive setup.\n'
            ;;
        setup-single)
            cat <<'EOF'
usage: switchlab setup-single [--bind IP] [--http-port PORT] [--restart no|unless-stopped] [--dry-run] [--up]

Configure single-switch mode (compose.yaml).
EOF
            ;;
        setup-host)
            cat <<'EOF'
usage: switchlab setup-host [--bind IP] [--http-port PORT] [--restart no|unless-stopped]
                            [--iface NAME] [--ips CIDR,...] [--apply-host] [--dry-run] [--up]

Configure Linux host-network multi-switch mode (compose.host.yaml).
EOF
            ;;
        setup-bridge)
            cat <<'EOF'
usage: switchlab setup-bridge [--bind IP] [--http-port PORT] [--restart no|unless-stopped]
                              (--ips IP,... | --count N) [--base-snmp-port PORT] [--base-coa-port PORT]
                              [--dry-run] [--up]

Configure Docker bridge multi-switch mode (compose.yaml:compose.multi.override.yaml).
EOF
            ;;
        up)
            printf 'usage: switchlab up [--build]\n\nStart Switch Lab (docker compose up -d).\n'
            ;;
        rebuild)
            printf 'usage: switchlab rebuild\n\nRebuild and start (docker compose up --build -d).\n'
            ;;
        update)
            printf 'usage: switchlab update [--force]\n\nPull latest changes and rebuild if updated (git pull --ff-only).\n'
            ;;
        down)
            printf 'usage: switchlab down\n\nStop and remove containers (docker compose down).\n'
            ;;
        stop)
            printf 'usage: switchlab stop\n\nStop containers (docker compose stop).\n'
            ;;
        restart)
            printf 'usage: switchlab restart\n\nRestart containers (docker compose restart).\n'
            ;;
        status)
            printf 'usage: switchlab status\n\nShow container status (docker compose ps).\n'
            ;;
        logs)
            printf 'usage: switchlab logs [-f|--follow] [--tail N]\n\nShow container logs (docker compose logs).\n'
            ;;
        reset)
            printf 'usage: switchlab reset [--dry-run]\n\nReset .env to default single-switch compose.yaml.\n'
            ;;
        reset-password)
            printf 'usage: switchlab reset-password [--db PATH] [--dry-run]\n\nClear administrator password hash in switch.db via the Switch Lab container.\n'
            ;;
    esac
}

require_value() {
    local opt="$1"
    local argc="$2"
    if [ "$argc" -lt 2 ]; then
        die_usage "Option ${opt} requires a value."
    fi
}

main() {
    trap 'printf "\n"; exit 0' INT

    if [ "$#" -eq 0 ]; then
        if [ -t 0 ]; then
            interactive_menu
            return $?
        fi
        print_help
        return 0
    fi

    local cmd="$1"
    shift

    case "$cmd" in
        -h|--help|help)
            print_help
            return 0
            ;;
        setup)
            if [ "$#" -gt 0 ]; then
                case "$1" in
                    -h|--help) print_subcommand_help setup; return 0 ;;
                    *) die_usage "Unknown option for setup: '$1'" ;;
                esac
            fi
            interactive_setup
            return $?
            ;;
        setup-single)
            if [ "$#" -eq 0 ] && [ -t 0 ]; then
                interactive_setup_single
                return $?
            fi
            local bind="127.0.0.1" http_port="8000" restart="no" dry_run=0 up=0
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help setup-single; return 0 ;;
                    --bind) require_value "$1" "$#"; bind="$2"; shift 2 ;;
                    --bind=*) bind="${1#*=}"; shift ;;
                    --http-port) require_value "$1" "$#"; http_port="$2"; shift 2 ;;
                    --http-port=*) http_port="${1#*=}"; shift ;;
                    --restart) require_value "$1" "$#"; restart="$2"; shift 2 ;;
                    --restart=*) restart="${1#*=}"; shift ;;
                    --dry-run) dry_run=1; shift ;;
                    --up) up=1; shift ;;
                    *) die_usage "Unknown option for setup-single: '$1'" ;;
                esac
            done
            do_setup_single "$bind" "$http_port" "$restart" "$dry_run" "$up"
            return $?
            ;;
        setup-host)
            if [ "$#" -eq 0 ] && [ -t 0 ]; then
                interactive_setup_host
                return $?
            fi
            local bind="" http_port="8000" restart="no" iface="" ips_raw="" apply_host=0 dry_run=0 up=0
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help setup-host; return 0 ;;
                    --bind) require_value "$1" "$#"; bind="$2"; shift 2 ;;
                    --bind=*) bind="${1#*=}"; shift ;;
                    --http-port) require_value "$1" "$#"; http_port="$2"; shift 2 ;;
                    --http-port=*) http_port="${1#*=}"; shift ;;
                    --restart) require_value "$1" "$#"; restart="$2"; shift 2 ;;
                    --restart=*) restart="${1#*=}"; shift ;;
                    --iface) require_value "$1" "$#"; iface="$2"; shift 2 ;;
                    --iface=*) iface="${1#*=}"; shift ;;
                    --ips) require_value "$1" "$#"; ips_raw="$2"; shift 2 ;;
                    --ips=*) ips_raw="${1#*=}"; shift ;;
                    --apply-host) apply_host=1; shift ;;
                    --dry-run) dry_run=1; shift ;;
                    --up) up=1; shift ;;
                    *) die_usage "Unknown option for setup-host: '$1'" ;;
                esac
            done
            [ -z "$bind" ] && bind="$(detect_local_ipv4)"
            PARSED_IPS=()
            if [ -n "$ips_raw" ]; then
                parse_host_ips "$ips_raw"
            fi
            do_setup_host "$bind" "$http_port" "$restart" "$iface" "$apply_host" "$dry_run" "$up"
            return $?
            ;;
        setup-bridge)
            if [ "$#" -eq 0 ] && [ -t 0 ]; then
                interactive_setup_bridge
                return $?
            fi
            local bind="127.0.0.1" http_port="8000" restart="no"
            local ips_raw="" has_ips=0 count="" has_count=0
            local base_snmp="1161" base_coa="13799" dry_run=0 up=0
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help setup-bridge; return 0 ;;
                    --bind) require_value "$1" "$#"; bind="$2"; shift 2 ;;
                    --bind=*) bind="${1#*=}"; shift ;;
                    --http-port) require_value "$1" "$#"; http_port="$2"; shift 2 ;;
                    --http-port=*) http_port="${1#*=}"; shift ;;
                    --restart) require_value "$1" "$#"; restart="$2"; shift 2 ;;
                    --restart=*) restart="${1#*=}"; shift ;;
                    --ips) require_value "$1" "$#"; ips_raw="$2"; has_ips=1; shift 2 ;;
                    --ips=*) ips_raw="${1#*=}"; has_ips=1; shift ;;
                    --count) require_value "$1" "$#"; count="$2"; has_count=1; shift 2 ;;
                    --count=*) count="${1#*=}"; has_count=1; shift ;;
                    --base-snmp-port) require_value "$1" "$#"; base_snmp="$2"; shift 2 ;;
                    --base-snmp-port=*) base_snmp="${1#*=}"; shift ;;
                    --base-coa-port) require_value "$1" "$#"; base_coa="$2"; shift 2 ;;
                    --base-coa-port=*) base_coa="${1#*=}"; shift ;;
                    --dry-run) dry_run=1; shift ;;
                    --up) up=1; shift ;;
                    *) die_usage "Unknown option for setup-bridge: '$1'" ;;
                esac
            done
            PARSED_IPS=()
            if [ "$has_ips" -eq 1 ]; then
                parse_bridge_ips "$ips_raw"
            fi
            do_setup_bridge "$bind" "$http_port" "$restart" "$has_ips" "$has_count" "$count" "$base_snmp" "$base_coa" "$dry_run" "$up"
            return $?
            ;;
        up)
            local build=0
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help up; return 0 ;;
                    --build) build=1; shift ;;
                    *) die_usage "Unknown option for up: '$1'" ;;
                esac
            done
            if [ "$build" -eq 1 ]; then
                run_compose up --build -d
            else
                run_compose up -d
            fi
            return $?
            ;;
        rebuild)
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help rebuild; return 0 ;;
                    *) die_usage "Unknown option for rebuild: '$1'" ;;
                esac
            done
            run_compose up --build -d
            return $?
            ;;
        update)
            local force=0
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help update; return 0 ;;
                    --force) force=1; shift ;;
                    *) die_usage "Unknown option for update: '$1'" ;;
                esac
            done
            do_update "$force"
            return $?
            ;;
        down)
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help down; return 0 ;;
                    *) die_usage "Unknown option for down: '$1'" ;;
                esac
            done
            run_compose down
            return $?
            ;;
        stop)
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help stop; return 0 ;;
                    *) die_usage "Unknown option for stop: '$1'" ;;
                esac
            done
            run_compose stop
            return $?
            ;;
        restart)
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help restart; return 0 ;;
                    *) die_usage "Unknown option for restart: '$1'" ;;
                esac
            done
            run_compose restart
            return $?
            ;;
        status)
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help status; return 0 ;;
                    *) die_usage "Unknown option for status: '$1'" ;;
                esac
            done
            run_compose ps
            return $?
            ;;
        logs)
            local log_args=(logs)
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help logs; return 0 ;;
                    -f|--follow) log_args+=(-f); shift ;;
                    --tail) require_value "$1" "$#"; log_args+=(--tail "$2"); shift 2 ;;
                    --tail=*) log_args+=(--tail "${1#*=}"); shift ;;
                    *) die_usage "Unknown option for logs: '$1'" ;;
                esac
            done
            run_compose "${log_args[@]}"
            return $?
            ;;
        reset)
            local dry_run=0
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help reset; return 0 ;;
                    --dry-run) dry_run=1; shift ;;
                    *) die_usage "Unknown option for reset: '$1'" ;;
                esac
            done
            do_reset "$dry_run"
            return $?
            ;;
        reset-password)
            local db_override="" dry_run=0
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -h|--help) print_subcommand_help reset-password; return 0 ;;
                    --db) require_value "$1" "$#"; db_override="$2"; shift 2 ;;
                    --db=*) db_override="${1#*=}"; shift ;;
                    --dry-run) dry_run=1; shift ;;
                    *) die_usage "Unknown option for reset-password: '$1'" ;;
                esac
            done
            do_reset_password "$db_override" "$dry_run"
            return $?
            ;;
        *)
            die_usage "Unknown command: '${cmd}'. Run './switchlab.sh --help' for usage."
            ;;
    esac
}

# Wrapping the entry call ensures Bash parses the entire script into memory
# before `update` can overwrite switchlab.sh via `git pull`.
{
    main "$@"
    exit $?
}
