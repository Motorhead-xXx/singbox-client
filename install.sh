#!/usr/bin/env bash
# singbox-client: установка sing-box (TUN) + опциональный корпоративный OpenVPN в Docker.
#
# Установка:
#   curl -fsSL https://raw.githubusercontent.com/Motorhead-xXx/singbox-client/main/install.sh | sudo bash
#
# Параметры (после bash -s --):
#   --link URL        ссылка hy2:// / hysteria2:// / vless:// (иначе спросит интерактивно);
#                     можно повторять: несколько подключений = балансировка
#   --file PATH       файл с конфигом sing-box или со ссылками (по одной на строку); тоже повторяется
#   --ovpn PATH|none  client.ovpn для корпоративного VPN; none — не ставить
#   --reconfigure     заново задать подключение, даже если конфиг уже есть
#   --no-start        всё подготовить, но контейнеры не запускать
#   --uninstall       остановить и удалить установку (Docker остаётся)
#   -y, --yes         не задавать вопросов
#
# Переменные: SB_DIR (по умолчанию /opt/singbox-client), SB_REPO, SB_REF.
# GITHUB_TOKEN (необязательно) нужен только для форка с приватным репозиторием.
set -euo pipefail

main() {
  local REPO="${SB_REPO:-Motorhead-xXx/singbox-client}"
  local REF="${SB_REF:-main}"
  local DIR="${SB_DIR:-/opt/singbox-client}"
  local LINKS=() FILES=() OVPN="" RECONF=0 NOSTART=0 UNINSTALL=0 YES=0
  local FAMILY="unknown" SRC="" TMP="" LAST=""
  local self="${BASH_SOURCE[0]:-}"

  log()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
  warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
  die()  { printf '\033[1;31mxx\033[0m %s\n' "$*" >&2; exit 1; }
  usage() { sed -n '2,/^set -euo/p' "${self:-/dev/null}" | sed '$d;s/^# \{0,1\}//'; }

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --link)        LINKS+=("${2:?--link требует значение}"); shift 2 ;;
      --file)        FILES+=("${2:?--file требует значение}"); shift 2 ;;
      --ovpn)        OVPN="${2:?--ovpn требует значение}"; shift 2 ;;
      --reconfigure) RECONF=1; shift ;;
      --no-start)    NOSTART=1; shift ;;
      --uninstall)   UNINSTALL=1; shift ;;
      -y|--yes)      YES=1; shift ;;
      -h|--help)     usage; return 0 ;;
      *) die "неизвестный параметр: $1 (см. --help)" ;;
    esac
  done

  if [[ $EUID -ne 0 ]]; then
    if [[ -n "$self" && -f "$self" ]] && command -v sudo >/dev/null; then
      exec sudo -E bash "$self" "$@"
    fi
    die "нужен root: ... | sudo bash"
  fi

  have_tty() { [[ $YES -eq 0 ]] && { : </dev/tty; } 2>/dev/null; }
  # ask "вопрос" -> ответ в REPLY (читаем с терминала: stdin занят curl-пайпом)
  ask() { read -r -p "$1" REPLY </dev/tty; }

  cleanup() { [[ -n "${TMP:-}" ]] && rm -rf "$TMP"; return 0; }
  trap cleanup EXIT

  detect_family() {
    local id="" like="" w
    if [[ -r /etc/os-release ]]; then
      id="$(. /etc/os-release; echo "${ID:-}")"
      like="$(. /etc/os-release; echo "${ID_LIKE:-}")"
    fi
    for w in $id $like; do
      case "$w" in
        debian|ubuntu|raspbian)             FAMILY=debian; return ;;
        fedora|rhel|centos|rocky|almalinux) FAMILY=rhel; return ;;
        arch|manjaro)                       FAMILY=arch; return ;;
        alpine)                             FAMILY=alpine; return ;;
        suse|opensuse*|sles)                FAMILY=suse; return ;;
      esac
    done
  }

  APT_UPDATED=0
  pkg_install() {
    case "$FAMILY" in
      debian)
        if [[ $APT_UPDATED -eq 0 ]]; then apt-get update -qq </dev/null; APT_UPDATED=1; fi
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" </dev/null ;;
      rhel)    if command -v dnf >/dev/null; then dnf install -y "$@" </dev/null; else yum install -y "$@" </dev/null; fi ;;
      arch)    pacman -S --needed --noconfirm "$@" </dev/null ;;
      alpine)  apk add --no-cache "$@" ;;
      suse)    zypper --non-interactive install "$@" </dev/null ;;
      *) die "неизвестный дистрибутив: поставьте вручную: $*" ;;
    esac
  }

  have_systemd() { command -v systemctl >/dev/null && [[ -d /run/systemd/system ]]; }

  ensure_tools() {
    local need=()
    command -v curl    >/dev/null || need+=(curl)
    command -v tar     >/dev/null || need+=(tar)
    command -v python3 >/dev/null || need+=(python3)
    if [[ ${#need[@]} -gt 0 ]]; then
      log "Ставлю: ${need[*]}"
      pkg_install "${need[@]}"
    fi
  }

  ensure_docker() {
    if ! command -v docker >/dev/null; then
      log "Docker не найден, ставлю (семейство: $FAMILY)"
      case "$FAMILY" in
        debian|rhel)
          local s; s="$(mktemp)"
          curl -fsSL https://get.docker.com -o "$s"
          sh "$s" </dev/null
          rm -f "$s" ;;
        arch)   pkg_install docker docker-compose ;;
        alpine) pkg_install docker docker-cli-compose ;;
        suse)   pkg_install docker docker-compose ;;
        *) die "не знаю, как ставить Docker на этой системе: https://docs.docker.com/engine/install/" ;;
      esac
    fi

    if have_systemd; then
      systemctl enable --now docker >/dev/null 2>&1 || true
    elif [[ "$FAMILY" == alpine ]]; then
      rc-update add docker default >/dev/null 2>&1 || true
      service docker start >/dev/null 2>&1 || true
    fi

    if ! docker compose version >/dev/null 2>&1; then
      log "Нет плагина docker compose, ставлю"
      case "$FAMILY" in
        debian) pkg_install docker-compose-plugin || pkg_install docker-compose-v2 ;;
        rhel)   pkg_install docker-compose-plugin ;;
        arch|suse) pkg_install docker-compose ;;
        alpine) pkg_install docker-cli-compose ;;
      esac
      docker compose version >/dev/null 2>&1 || die "docker compose не заработал"
    fi
  }

  # --- исходники: локальный чекаут или tarball из GitHub ---
  fetch_sources() {
    if [[ -n "$self" && -f "$self" ]]; then
      local d; d="$(cd "$(dirname "$self")" && pwd)"
      if [[ -f "$d/docker-compose.yml" && -f "$d/lib/gen_config.py" ]]; then SRC="$d"; return; fi
    fi
    TMP="$(mktemp -d)"
    local token="${GITHUB_TOKEN:-${GH_TOKEN:-}}" auth=() code
    [[ -n "$token" ]] && auth=(-H "Authorization: Bearer $token")
    log "Скачиваю $REPO@$REF"
    code="$(curl -sSL -o "$TMP/src.tgz" -w '%{http_code}' "${auth[@]}" \
      -H "Accept: application/vnd.github+json" \
      "https://api.github.com/repos/$REPO/tarball/$REF")" || die "не удалось подключиться к GitHub"
    if [[ "$code" != 200 ]]; then
      [[ -z "$token" ]] && warn "если репозиторий приватный, задайте GITHUB_TOKEN (read-доступ к $REPO)"
      die "GitHub ответил $code при загрузке $REPO@$REF"
    fi
    mkdir "$TMP/src"
    tar -xzf "$TMP/src.tgz" -C "$TMP/src" --strip-components=1
    SRC="$TMP/src"
  }

  install_files() {
    mkdir -p "$DIR"
    if [[ "$(cd "$SRC" && pwd)" != "$(cd "$DIR" && pwd)" ]]; then
      # пользовательские данные (конфиг, .env, ovpn) не затираем и не копируем из чекаута
      tar -C "$SRC" --exclude=.git --exclude=./.env --exclude=./singbox/config.json \
          --exclude='*.ovpn' --exclude=./singbox/cache --exclude=./singbox/ui -cf - . | tar -C "$DIR" -xf -
    fi
    mkdir -p "$DIR/singbox/cache" "$DIR/singbox/ui"
    chmod +x "$DIR/install.sh" 2>/dev/null || true
  }

  set_env() { # set_env KEY VALUE
    touch "$DIR/.env"; chmod 600 "$DIR/.env"
    sed -i "/^$1=/d" "$DIR/.env"
    printf '%s=%s\n' "$1" "$2" >>"$DIR/.env"
  }
  unset_env() { [[ -f "$DIR/.env" ]] && sed -i "/^$1=/d" "$DIR/.env"; return 0; }

  image() { grep -E '^SINGBOX_IMAGE=' "$DIR/.env" 2>/dev/null | cut -d= -f2- || true; }

  # check_config FILE: проверяет конфиг самим sing-box
  check_config() {
    local custom img; custom="$(image)"; img="${custom:-singbox-lx:latest}"
    if [[ -z "$custom" ]] && ! docker image inspect "$img" >/dev/null 2>&1; then
      log "Собираю образ sing-box-lx"
      compose build singbox
    fi
    docker run --rm -v "$1":/etc/sing-box/config.json:ro "$img" check -c /etc/sing-box/config.json 2>&1
  }

  # try_build: собирает конфиг из LINKS/FILES; 0 — успех
  try_build() {
    local cfg="$DIR/singbox/config.json" new="$DIR/singbox/config.json.new" args=() out x
    for x in "${LINKS[@]}"; do args+=(--link "$x"); done
    for x in "${FILES[@]}"; do args+=(--file "$x"); done
    out="$(python3 -I "$DIR/lib/gen_config.py" --template "$DIR/singbox/config.template.json" \
           --output "$new" "${args[@]}" 2>&1)" || { warn "$out"; rm -f "$new"; return 1; }
    log "$out"
    if ! out="$(check_config "$new")"; then
      warn "sing-box не принял конфиг:"; printf '%s\n' "$out" >&2; rm -f "$new"; return 1
    fi
    mv -f "$new" "$cfg"; chmod 600 "$cfg"
  }

  expand_home() { # ~ -> домашний каталог того, кто запустил sudo
    local h="$HOME"
    [[ -n "${SUDO_USER:-}" ]] && h="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    # shellcheck disable=SC2088
    case "$1" in "~") echo "$h" ;; "~/"*) echo "$h/${1#\~/}" ;; *) echo "$1" ;; esac
  }

  # add_input "ссылка или путь": кладёт в LINKS/FILES; 1 — файл не найден
  add_input() {
    local v="$1"
    if [[ "$v" =~ ^[A-Za-z][A-Za-z0-9+.-]*:// ]]; then LINKS+=("$v"); LAST="link"
    else
      v="$(expand_home "$v")"
      [[ -f "$v" ]] || { warn "файл не найден: $v"; return 1; }
      FILES+=("$v"); LAST="file"
    fi
  }
  drop_last() { if [[ "$LAST" == link ]]; then unset 'LINKS[-1]'; else unset 'FILES[-1]'; fi; }
  trim() { local v="${1//[$'\r\n']/}"; v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"; printf '%s' "$v"; }

  configure_proxy() {
    local cfg="$DIR/singbox/config.json" v i
    if [[ -f "$cfg" && $RECONF -eq 0 && ${#LINKS[@]} -eq 0 && ${#FILES[@]} -eq 0 ]]; then
      log "Конфиг уже есть ($cfg), оставляю. Заново: --reconfigure"
      return
    fi
    if [[ ${#LINKS[@]} -gt 0 || ${#FILES[@]} -gt 0 ]]; then
      for i in "${!FILES[@]}"; do FILES[i]="$(expand_home "${FILES[$i]}")"; done
      try_build || die "не удалось собрать конфиг"
      return
    fi
    have_tty || die "нет терминала: передайте --link или --file"

    echo "Вставьте ссылку на подключение (hy2://, vless://) или путь к файлу клиентского конфига."
    while true; do
      ask "> "; v="$(trim "$REPLY")"
      [[ -z "$v" ]] && die "пусто, выхожу"
      add_input "$v" || continue
      try_build && break
      drop_last
    done

    echo "Можно добавить ещё подключения: при нескольких включается балансировка (быстрейший узел + failover)."
    while true; do
      ask "Ещё ссылка или файл (Enter — закончить): "; v="$(trim "$REPLY")"
      [[ -z "$v" ]] && break
      add_input "$v" || continue
      try_build || drop_last
    done
  }

  configure_ovpn() {
    local dst="$DIR/openvpn-corp/client.ovpn"
    if [[ "$OVPN" == none ]]; then unset_env COMPOSE_PROFILES; return; fi
    if [[ -z "$OVPN" ]]; then
      if [[ -f "$dst" ]]; then set_env COMPOSE_PROFILES corp; log "Корпоративный OpenVPN: оставляю текущий client.ovpn"; return; fi
      have_tty || return 0
      while true; do
        ask "Путь к client.ovpn для корпоративного VPN (Enter — пропустить): "; OVPN="${REPLY//[$'\r\n']/}"
        [[ -z "$OVPN" ]] && { unset_env COMPOSE_PROFILES; return; }
        OVPN="$(expand_home "$OVPN")"
        [[ -f "$OVPN" ]] && break
        warn "файл не найден: $OVPN"
      done
    fi
    OVPN="$(expand_home "$OVPN")"
    [[ -f "$OVPN" ]] || die "client.ovpn не найден: $OVPN"
    install -m 600 "$OVPN" "$dst"
    set_env COMPOSE_PROFILES corp
    log "Корпоративный OpenVPN включён"
  }

  ensure_tun() {
    [[ -c /dev/net/tun ]] || modprobe tun 2>/dev/null || true
    [[ -c /dev/net/tun ]] || die "нет /dev/net/tun (модуль ядра tun недоступен)"
    if have_systemd && [[ -d /etc/modules-load.d && ! -f /etc/modules-load.d/tun.conf ]]; then
      echo tun >/etc/modules-load.d/tun.conf
    fi
  }

  compose() { docker compose --project-directory "$DIR" "$@"; }

  start() {
    ensure_tun
    log "Тяну образы и запускаю"
    compose pull --ignore-buildable --quiet 2>/dev/null || compose pull --quiet || true
    compose up -d --build --remove-orphans
    sleep 5
    if [[ "$(docker inspect -f '{{.State.Running}}' singbox 2>/dev/null)" != true ]]; then
      docker logs --tail 30 singbox >&2 || true
      die "контейнер singbox не запустился"
    fi
    log "singbox работает"
    docker logs --tail 5 singbox 2>&1 | sed 's/^/    /' || true
  }

  uninstall() {
    [[ -d "$DIR" ]] || die "$DIR не найден, нечего удалять"
    if [[ $YES -eq 0 ]]; then
      have_tty || die "нет терминала: добавьте --yes"
      ask "Удалить $DIR вместе с конфигом и client.ovpn? [y/N] "
      [[ "$REPLY" =~ ^[Yy] ]] || { echo "отмена"; return; }
    fi
    compose down --remove-orphans --rmi local 2>/dev/null || true
    rm -rf "$DIR"
    log "Удалено. Docker оставлен на месте."
  }

  # ---------------------------------------------------------------
  detect_family
  if [[ $UNINSTALL -eq 1 ]]; then uninstall; return; fi

  ensure_tools
  fetch_sources
  ensure_docker
  install_files
  configure_proxy
  configure_ovpn

  if [[ $NOSTART -eq 1 ]]; then
    log "Готово (без запуска). Запуск: docker compose --project-directory $DIR up -d --build"
    return
  fi
  start
  log "Готово. Каталог: $DIR (обновление: повторить установку; удаление: --uninstall)"
}

main "$@"
