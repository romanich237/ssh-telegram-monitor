#!/usr/bin/env bash
# Установка и обновление с резервной копией. PAM/sshd_config/брандмауэр не изменяются.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
mode=auto; action=install; setup=false; noninteractive=false; local_requested=false; full=false
source scripts/install-deps.sh
source scripts/setup-full.sh
for arg in "$@"; do
  case "$arg" in
    --privileged) mode=root ;;
    --all-features) mode=root;full=true;setup=true ;;
    --isolated) mode=isolated ;;
    --monitor-only) mode=monitor ;;
    --setup) setup=true ;;
    --non-interactive) noninteractive=true ;;
    --local-postgres) local_requested=true ;;
    --rollback) action=rollback ;;
    --uninstall) action=uninstall ;;
    --pm2) action=pm2 ;;
    *) echo "Использование: $0 [--setup] [--local-postgres] [--monitor-only|--isolated|--privileged|--all-features|--pm2|--rollback|--uninstall]"; exit 1 ;;
  esac
done
if $full && { $noninteractive || [[ ! -t 0 || $action != install ]]; };then
  echo "Режим --all-features требует интерактивной установки через systemd.";exit 1
fi
provision_local(){
  local file=$1 marker has_uri uri=''
  marker=$("$node_bin" scripts/setup-env.js get "$file" DATABASE_LOCAL)
  has_uri=$("$node_bin" scripts/setup-env.js get "$file" DATABASE_HAS_URL)
  if [[ $marker =~ ^(true|1)$ && $has_uri == true ]];then
    echo 'Локальная PostgreSQL уже настроена, используем существующую БД.'
  else
    if [[ $EUID -eq 0 ]];then uri=$(bash scripts/install-postgres.sh)
    else echo 'Для установки локального PostgreSQL будет запрошен sudo.' >&2;uri=$(sudo bash scripts/install-postgres.sh);fi
    [[ $uri == postgresql://* ]]||{ echo 'Не удалось получить URI локальной БД';return 1; }
  fi
  SETUP_DB_TYPE=postgres SETUP_DATABASE_LOCAL=true SETUP_DATABASE_URL="$uri" "$node_bin" scripts/setup-env.js configure "$file"
  unset uri
}
configure_db(){
  local file=$1 current choice url='' instance='' ca='' auto interval allow_pam local_db display
  current=$("$node_bin" scripts/setup-env.js get "$file" DATABASE_TYPE);current=${current:-sqlite}
  local_db=$("$node_bin" scripts/setup-env.js get "$file" DATABASE_LOCAL);local_db=${local_db:-false}
  [[ $local_db != 1 ]] || local_db=true;[[ $local_db != 0 ]] || local_db=false
  display=$current;[[ $current != postgres || $local_db != true ]]||display='PostgreSQL (локально)'
  echo "База данных сейчас: $display"
  echo '1 — SQLite (локально)'
  echo '2 — PostgreSQL (существующая внешняя/облачная БД, например Neon или Supabase)'
  echo '3 — Установить PostgreSQL на этом сервере (Ubuntu/Debian)'
  read -rp "Выберите [оставить текущую]: " choice
  case "${choice:-keep}" in
    1) if [[ $current == postgres ]];then
         echo 'Данные PostgreSQL не переносятся обратно автоматически. Существующая БД останется нетронутой.'
         read -rp 'Переключиться на локальную SQLite? [y/N]: ' confirm;[[ $confirm =~ ^[yY]$ ]]||return 1
       fi; current=sqlite ;;
    2) current=postgres
       read -rsp 'PostgreSQL URI (скрыт; Enter — сохранить ранее указанный внешний URI): ' url;echo
       if [[ $local_db == true && -z $url ]];then echo 'При переходе на внешний PostgreSQL укажите новый URI';return 1;fi
       local_db=false
       read -rp 'Уникальный ID инстанса [hostname/текущий]: ' instance
       read -rp 'Путь к CA-сертификату [системные CA/текущий]: ' ca ;;
    3) if [[ $current == postgres && $local_db != true ]];then
         echo 'Внешняя PostgreSQL останется нетронутой; её данные не переносятся автоматически.'
         read -rp 'Создать отдельную локальную БД? [y/N]: ' confirm;[[ $confirm =~ ^[yY]$ ]]||return 1
       fi
       provision_local "$file";current=postgres;local_db=true ;;
    keep) ;;
    *) echo 'Некорректный выбор';return 1;;
  esac
  auto=$("$node_bin" scripts/setup-env.js get "$file" AUTO_UPDATE_ENABLED);auto=${auto:-false}; [[ $auto != 1 ]] || auto=true; [[ $auto != 0 ]] || auto=false
  read -rp "Автообновление GitHub? [y/n, текущий $auto]: " choice
  case "${choice:-keep}" in y|Y)auto=true;;n|N)auto=false;;keep);;*)return 1;;esac
  interval=$("$node_bin" scripts/setup-env.js get "$file" AUTO_UPDATE_INTERVAL_SECONDS);interval=${interval:-60}
  allow_pam=$("$node_bin" scripts/setup-env.js get "$file" AUTO_UPDATE_ALLOW_PAM);allow_pam=${allow_pam:-false}; [[ $allow_pam != 1 ]] || allow_pam=true; [[ $allow_pam != 0 ]] || allow_pam=false
  if [[ $auto == true ]];then
    read -rp "Интервал проверки обновлений в секундах [$interval]: " choice;interval=${choice:-$interval}
    if ! [[ $interval =~ ^[0-9]{1,6}$ ]] || ((10#$interval<60 || 10#$interval>604800));then echo "Укажите от 60 до 604800 секунд (7 дней).";return 1;fi
    if [[ $("$node_bin" scripts/setup-env.js get "$file" 2FA_ENABLED) =~ ^(true|1)$ ]];then
      echo 'Автообновление временно останавливает PAM. Не включайте без резервного доступа.'
      read -rp 'Разрешить при активном PAM? [y/N]: ' choice
      if [[ $choice =~ ^[yY]$ ]];then allow_pam=true;else allow_pam=false;fi
    fi
  fi
  SETUP_DB_TYPE="$current" SETUP_DATABASE_LOCAL="$local_db" SETUP_DATABASE_URL="$url" SETUP_DATABASE_INSTANCE="$instance" SETUP_DATABASE_CA="${ca:-}" SETUP_AUTO_UPDATE="$auto" SETUP_AUTO_INTERVAL="$interval" SETUP_ALLOW_PAM="$allow_pam" "$node_bin" scripts/setup-env.js configure "$file"
  unset url
}
npm_for(){
  local root=$1
  if [[ -f "$(dirname "$node_bin")/../lib/node_modules/npm/bin/npm-cli.js" ]];then
    (cd "$root";"$node_bin" "$(dirname "$node_bin")/../lib/node_modules/npm/bin/npm-cli.js" ci --include=optional --ignore-scripts --no-audit --no-fund)
  else
    command -v npm >/dev/null || { echo 'Для PostgreSQL требуется npm';return 1; }
    (cd "$root";PATH="$(dirname "$node_bin"):$PATH" npm ci --include=optional --ignore-scripts --no-audit --no-fund)
  fi
  (cd "$root";"$node_bin" --input-type=module -e 'await import("pg")')
}
if [[ $action == pm2 ]]; then
  [[ $EUID -ne 0 ]] || { echo "Для обычного PM2 используйте непривилегированного пользователя"; exit 1; }
  command -v pm2 >/dev/null || { echo "Установите PM2 отдельно: npm install -g pm2"; exit 1; }
  node_bin=$(choose_node) || { echo "Требуется Node.js >=22.13";exit 1; }
  pm_fresh=false
  if ! pm2 describe ssh-telegram-monitor >/dev/null 2>&1;then pm_fresh=true;fi
  if [[ ! -f .env ]];then
    cp .env.example .env;chmod 0600 .env
    if ! $noninteractive && [[ -t 0 ]];then
      read -rsp 'Токен Telegram: ' token;echo;read -rp 'Личный Telegram ID: ' owner
      [[ $token =~ ^[0-9]+:[A-Za-z0-9_-]+$ && $owner =~ ^[1-9][0-9]{0,15}$ ]]||exit 1
      sed -i "s|^BOT_TOKEN=.*|BOT_TOKEN=$token|;s|^TELEGRAM_CHAT_ID=.*|TELEGRAM_CHAT_ID=$owner|" .env;unset token owner
    else echo 'Заполните .env и повторите запуск';exit 0;fi
  fi
  if $local_requested;then provision_local .env
  elif ! $noninteractive && [[ -t 0 ]] && { $setup||$pm_fresh; };then configure_db .env;fi
  db_type=$("$node_bin" scripts/setup-env.js get .env DATABASE_TYPE)
  [[ $db_type != postgres ]] || npm_for "$PWD"
  "$node_bin" scripts/check-database.js
  SSH_MONITOR_NODE="$node_bin" pm2 startOrRestart ecosystem.config.cjs --only ssh-telegram-monitor --update-env
  read -r auto interval allow_pam database < <("$node_bin" scripts/updater-settings.js .env)
  if [[ $auto == true ]];then
    SSH_MONITOR_NODE="$node_bin" pm2 startOrRestart ecosystem.config.cjs --only ssh-telegram-updater --update-env
  else pm2 delete ssh-telegram-updater >/dev/null 2>&1 || true;fi
  pm2 save
  exit
fi
[[ $EUID -eq 0 ]] || { echo "Запустите через sudo: sudo bash install.sh"; exit 1; }
command -v systemctl >/dev/null && command -v journalctl >/dev/null || { echo "Требуется Linux с systemd/journald"; exit 1; }
environment=/etc/ssh-telegram-monitor.env
target=/opt/ssh-telegram-monitor
units=/etc/systemd/system
service=ssh-telegram-monitor.service
helper=ssh-telegram-privileged.service
updater=ssh-telegram-update.service
timer=ssh-telegram-update.timer
backup=/var/backups/ssh-telegram-monitor
command -v flock >/dev/null && { exec 8>/run/lock/ssh-telegram-monitor-install.lock;flock -n 8||{ echo "Установка уже выполняется";exit 1; }; }
pam_hook() { [[ -f /etc/pam.d/sshd ]] && grep -Eq '^[[:space:]]*[^#[:space:]].*(ssh-telegram-monitor|ssh_2fa_check|ssh_login_notify|ssh_pam_2fa)' /etc/pam.d/sshd; }
if [[ $action == uninstall ]]; then
  if pam_hook; then echo 'Сначала безопасно удалите PAM-хук и проверьте резервный SSH-доступ.';exit 1;fi
  systemctl disable --now "$timer" "$service" "$helper" 2>/dev/null || true
  rm -f "$units/$service" "$units/$helper" "$units/$updater" "$units/$timer"
  systemctl daemon-reload
  # Настройки, база, резервные копии и пользователь сохраняются.
  [[ ! -d $target ]] || mv "$target" "$target.removed.$(date +%s)"
  echo 'Службы удалены. Конфигурация и состояние сохранены.'
  exit
fi
restore_backup() {
  local dir=$1
  [[ -d "$dir/app" && -f "$dir/$service" && -f "$dir/environment" ]] || return 1
  systemctl stop "$service" "$helper" 2>/dev/null || true
  local timestamp; timestamp=$(date +%s)
  [[ ! -e $target ]] || mv "$target" "$target.failed.$timestamp"
  cp -a "$dir/app" "$target"
  cp -a "$dir/$service" "$units/$service"
  install -m 0600 "$dir/environment" "$environment"
  chown --reference="$dir/environment" "$environment"; chmod --reference="$dir/environment" "$environment"
  if [[ -f "$dir/$helper" ]]; then cp -a "$dir/$helper" "$units/$helper"; else systemctl disable "$helper" 2>/dev/null || true;rm -f "$units/$helper"; fi
  # Сохраняем новую БД отдельно, чтобы не потерять события после обновления.
  for name in ssh-telegram-monitor ssh-telegram-privileged; do
    if [[ -d "$dir/$name" ]]; then
      [[ ! -d "/var/lib/$name" ]] || mv "/var/lib/$name" "/var/lib/$name.failed.$timestamp"
      cp -a "$dir/$name" "/var/lib/$name"
    fi
  done
  for unit in "$updater" "$timer";do if [[ -f "$dir/$unit" ]];then cp -a "$dir/$unit" "$units/$unit";else systemctl disable --now "$unit" 2>/dev/null || true;rm -f "$units/$unit";fi;done
  systemctl daemon-reload
  if [[ -f "$dir/$timer" && -f "$dir/auto-enabled" ]];then systemctl enable --now "$timer";fi
  if [[ -f "$dir/$helper" ]];then systemctl enable --now "$helper";fi
  systemctl enable --now "$service"
}
if [[ $action == rollback ]]; then
  [[ -d "$backup/latest" ]] || { echo 'Резервная копия не найдена';exit 1; }
  restore_backup "$backup/latest"; echo 'Предыдущая версия восстановлена.';exit
fi
if [[ -f /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "Система: ${PRETTY_NAME:-Linux}"
fi
fresh=false;[[ -f $environment ]]||fresh=true
if ! $noninteractive && [[ -t 0 ]] && { $setup||$fresh; };then
  if [[ $mode == auto ]] || $setup;then
  default_mode=1
  case "$mode" in
    isolated) default_mode=2 ;;
    root) default_mode=3 ;;
    auto)
      if [[ -f "$units/$service" ]];then
        if grep -q '^User=root$' "$units/$service";then
          default_mode=3
          if [[ -f $environment ]] && grep -Fqx "INSTALL_PROFILE='full'" "$environment";then default_mode=5;fi
        elif grep -q '^Environment=USE_PRIVILEGED_HELPER=true$' "$units/$service";then default_mode=2;fi
      fi ;;
  esac
  echo
  echo 'Как будет работать монитор?'
  echo '  1. Только мониторинг (рекомендуется для начала)'
  echo '     SSH-уведомления, статистика и состояние сервера. Без управления системой.'
  echo '  2. Мониторинг и управление сервером'
  echo '     Пользователи, ключи и Fail2Ban при включении в настройках.'
  echo '     Бот без root, отдельная служба выполняет системные операции. Без PAM/2FA.'
  echo '  3. Полный доступ с Telegram 2FA (PAM)'
  echo '     Служба работает от root; доступны системные операции и подтверждения SSH.'
  echo '     PAM и 2FA настраиваются отдельно. Нужен резервный доступ к серверу.'
  echo '  4. Запуск через PM2'
  echo '     Для тех, кто уже использует PM2; обычный мониторинг без root.'
  echo '  5. Все функции (расширенная настройка)'
  echo '     Полный мониторинг, управление системой, отчёты, Fail2Ban, Telegram 2FA и IPinfo.'
  echo '     Мастер предложит настроить дополнительные функции. PAM и брандмауэр не меняются.'
  if $full;then default_mode=5;fi
  read -rp "Выберите режим [$default_mode]: " answer
  full=false; profile_selected=true
  case "${answer:-$default_mode}" in
    1) mode=monitor ;;
    2) mode=isolated ;;
    3) mode=root ;;
    4) echo 'Для PM2 выйдите из sudo и выполните: bash install.sh --pm2 --setup';exit ;;
    5) mode=root;full=true ;;
    *) echo 'Выберите число от 1 до 5.';exit 1 ;;
  esac
  fi
  if [[ ! -f $environment && ! -f .env ]];then
    read -rsp 'Токен Telegram: ' token;echo
    read -rp 'Личный Telegram ID: ' owner
    [[ $token =~ ^[0-9]+:[A-Za-z0-9_-]+$ && $owner =~ ^[1-9][0-9]{0,15}$ ]] || { echo 'Некорректный токен или ID';exit 1; }
    umask 077;cp .env.example .env
    sed -i "s|^BOT_TOKEN=.*|BOT_TOKEN=$token|;s|^TELEGRAM_CHAT_ID=.*|TELEGRAM_CHAT_ID=$owner|" .env
    unset token owner
    echo 'При необходимости отредактируйте дополнительные параметры в .env.'
  fi
  if [[ $mode == isolated || $mode == root ]] && ! command -v fail2ban-client >/dev/null;then
    read -rp 'Установить Fail2Ban из репозиториев системы? [y/N]: ' answer
    if [[ $answer =~ ^[yY]$ ]];then
      if command -v apt-get >/dev/null;then apt-get update && apt-get install -y fail2ban
      elif command -v dnf >/dev/null;then dnf install -y fail2ban
      elif command -v pacman >/dev/null;then pacman -S --needed fail2ban
      elif command -v zypper >/dev/null;then zypper --non-interactive install fail2ban
      else echo 'Установите Fail2Ban через пакетный менеджер вручную.';fi
    fi
  fi
fi
if ! node_bin=$(choose_node);then
  if [[ -x /usr/bin/apt-get ]] && ! $noninteractive;then
    echo 'Установка зависимостей Ubuntu/Debian и официальной сборки Node.js 22 LTS.'
    install_apt_dependencies
    node_bin=$(choose_node)
  else echo 'Требуется Node.js 22.13 или новее.';exit 1;fi
fi
[[ $node_bin =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo 'Некорректный путь к Node.js';exit 1; }
# Не запускаем root-службу с Node.js из домашнего каталога обычного пользователя.
"$node_bin" --input-type=module -e 'import fs from "node:fs";import path from "node:path";for(let p=fs.realpathSync(process.execPath);;p=path.dirname(p)){const s=fs.statSync(p);if(s.uid!==0||s.mode&0o022)throw Error("Небезопасный путь к Node.js: "+p);if(p==="/")break;}'
if [[ -x /usr/bin/apt-get ]] && ! $noninteractive && { ! command -v git >/dev/null || ! command -v curl >/dev/null || ! command -v flock >/dev/null; };then install_apt_dependencies;fi
getent group systemd-journal >/dev/null || { echo 'Не найдена группа systemd-journal';exit 1; }
for unit in telegram-ui-manager telegram-callback-handler ssh-failed-monitor telegram-action-handler;do
  if systemctl is-active --quiet "$unit.service";then echo "Обнаружена служба v3: $unit. Выполните миграцию по README.";exit 1;fi
done
if [[ -f /etc/pam.d/sshd ]] && grep -Eq '^[[:space:]]*[^#[:space:]].*(ssh_2fa_check|ssh_login_notify|ssh_pam_2fa)' /etc/pam.d/sshd;then echo 'Обнаружены старые PAM-обработчики. Выполните миграцию.';exit 1;fi
if [[ ! -e $environment ]];then
  if [[ -f .env ]];then install -m 0600 -o root -g root .env "$environment"
  else install -m 0600 -o root -g root .env.example "$environment";echo "Заполните $environment и повторите установку.";exit 0;fi
fi
if [[ $mode == auto ]];then
  if [[ -f "$units/$service" ]] && grep -q '^User=root$' "$units/$service";then mode=root
  elif [[ -f "$units/$service" ]] && grep -q '^Environment=USE_PRIVILEGED_HELPER=true$' "$units/$service";then mode=isolated
  else mode=monitor;fi
fi
if [[ $mode != root ]] && pam_hook;then echo 'PAM-хук активен: сохраните --privileged до безопасного отключения PAM.';exit 1;fi
run_user=ssh-monitor
if [[ $mode == root ]];then run_user=root
elif ! id "$run_user" >/dev/null 2>&1;then useradd --system --user-group --no-create-home --shell "$(command -v nologin)" "$run_user";fi
if [[ $run_user != root ]] && { [[ $(id -u "$run_user") -ge 1000 ]] || [[ $(id -u "$run_user") -eq 0 ]]; };then echo 'Имя ssh-monitor занято обычным пользователем';exit 1;fi
run_group="$(id -gn "$run_user")"
use_helper=false; [[ $mode != isolated ]] || use_helper=true
candidate=$(mktemp /etc/ssh-telegram-monitor.env.candidate.XXXXXX)
cp "$environment" "$candidate";chmod 0600 "$candidate"
trap 'rm -f "$candidate"' EXIT
if $full;then configure_full "$candidate";elif [[ ${profile_selected:-false} == true ]];then "$node_bin" scripts/setup-env.js manual-profile "$candidate";fi
if $local_requested;then provision_local "$candidate"
elif ! $noninteractive && [[ -t 0 ]] && { $setup||$fresh; };then configure_db "$candidate";fi
db_type=$("$node_bin" scripts/setup-env.js get "$candidate" DATABASE_TYPE);db_type=${db_type:-sqlite}
db_local=$("$node_bin" scripts/setup-env.js get "$candidate" DATABASE_LOCAL)
ENV_FILE="$candidate" STATE_DIR=/var/lib/ssh-telegram-monitor USE_PRIVILEGED_HELPER="$use_helper" "$node_bin" --input-type=module -e 'import {loadConfig} from "./src/config.js";const c=loadConfig();if(process.argv[1]==="monitor"&&(c.systemAdmin||c.blocking||c.twoFA))throw Error("Выберите --isolated или --privileged");if(c.twoFA&&process.argv[1]!=="root")throw Error("PAM нужен --privileged");' "$mode"
for file in src/*.js;do "$node_bin" --check "$file";done
# Код сохраняется в staging до остановки текущей службы.
stage=$(mktemp -d /opt/ssh-telegram-monitor.staging.XXXXXX)
trap 'rm -rf "$stage";rm -f "$candidate"' EXIT
chmod 0755 "$stage";install -d -m 0755 "$stage/src"
for file in src/*.js;do install -m 0644 "$file" "$stage/src/";done
install -m 0644 package.json package-lock.json "$stage/"
install -d -m 0755 "$stage/scripts"
for file in scripts/*.js;do install -m 0644 "$file" "$stage/scripts/";done
install -m 0755 update.sh "$stage/"
if [[ $db_type == postgres ]];then npm_for "$stage";fi
chown root:"$run_group" "$candidate";chmod 0640 "$candidate"
if [[ $run_user == root ]];then
  ENV_FILE="$candidate" STATE_DIR=/var/lib/ssh-telegram-monitor USE_PRIVILEGED_HELPER="$use_helper" "$node_bin" "$stage/scripts/check-database.js"
else
  runuser -u "$run_user" -- env ENV_FILE="$candidate" STATE_DIR=/var/lib/ssh-telegram-monitor USE_PRIVILEGED_HELPER="$use_helper" "$node_bin" "$stage/scripts/check-database.js"
fi
(cd "$stage";"$node_bin" --test scripts/verify.js)
read -r auto interval allow_pam database < <("$node_bin" scripts/updater-settings.js "$candidate")

current_backup=''
if [[ -d $target && -f "$units/$service" ]];then
  install -d -m 0700 "$backup"
  current_backup=$(mktemp -d "$backup/version.XXXXXX")
  systemctl stop "$service"
  systemctl stop "$helper" 2>/dev/null || true
  cp -a "$target" "$current_backup/app"
  cp -a "$units/$service" "$current_backup/$service"
  [[ ! -f "$units/$helper" ]] || cp -a "$units/$helper" "$current_backup/$helper"
  cp -a "$environment" "$current_backup/environment"
  for unit in "$updater" "$timer";do [[ ! -f "$units/$unit" ]]||cp -a "$units/$unit" "$current_backup/$unit";done
  if systemctl is-enabled --quiet "$timer";then touch "$current_backup/auto-enabled";fi
  for name in ssh-telegram-monitor ssh-telegram-privileged;do [[ ! -d "/var/lib/$name" ]] || cp -a "/var/lib/$name" "$current_backup/$name";done
  ln -sfn "$current_backup" "$backup/latest"
fi
rollback_on_failure(){
  code=$?;trap - ERR
  if [[ -n $current_backup ]];then echo 'Ошибка обновления: выполняется откат';restore_backup "$current_backup" || echo 'Автооткат не удался: проверьте службы и резервную копию';fi
  exit "$code"
}
trap rollback_on_failure ERR
install -m 0640 -o root -g "$run_group" "$candidate" "$environment"
old="$target.previous.$(date +%s)"
[[ ! -e $target ]] || mv "$target" "$old"
mv "$stage" "$target"
sed -e "s|@RUN_USER@|$run_user|g" -e "s|@RUN_GROUP@|$run_group|g" -e "s|@NODE@|$node_bin|g" -e "s|@HELPER@|$use_helper|g" systemd/ssh-telegram-monitor.service > "$units/$service"
if [[ $db_type == postgres && $db_local =~ ^(true|1)$ ]];then
  sed -i '/^After=network-online.target$/a After=postgresql.service' "$units/$service"
fi
if [[ $run_user != root ]];then
  sed -i '/^NoNewPrivileges=true$/a ProtectSystem=strict\nPrivateTmp=true\nProtectHome=read-only\nProtectKernelTunables=true\nProtectKernelModules=true\nProtectControlGroups=true\nRestrictSUIDSGID=true\nCapabilityBoundingSet=' "$units/$service"
fi
chmod 0644 "$units/$service"
if $use_helper;then
  sed -e "s|@RUN_GROUP@|$run_group|g" -e "s|@NODE@|$node_bin|g" systemd/ssh-telegram-privileged.service > "$units/$helper"
  chmod 0644 "$units/$helper"
else
  systemctl disable --now "$helper" 2>/dev/null || true
  rm -f "$units/$helper"
fi
sed "s|@NODE@|$node_bin|g" systemd/ssh-telegram-update.service > "$units/$updater"
sed "s|@INTERVAL@|$interval|g" systemd/ssh-telegram-update.timer > "$units/$timer"
chmod 0644 "$units/$updater" "$units/$timer"
systemctl daemon-reload
if [[ $auto == true ]];then systemctl enable --now "$timer";systemctl restart "$timer";else systemctl disable --now "$timer" 2>/dev/null||true;fi
if $use_helper;then systemctl enable --now "$helper";sleep 1;systemctl is-active --quiet "$helper";fi
systemctl enable "$service";systemctl restart "$service"
ready=false
for attempt in $(seq 1 30);do
  pid=$(systemctl show "$service" --property=MainPID --value)
  if [[ $pid =~ ^[1-9][0-9]*$ ]] && systemctl is-active --quiet "$service" && "$node_bin" --input-type=module -e 'import fs from "node:fs";const file="/var/lib/ssh-telegram-monitor/ready.json";try{const s=fs.lstatSync(file);if(!s.isFile()||s.size>4096)process.exit(1);const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);const r=JSON.parse(fs.readFileSync(fd,"utf8"));fs.closeSync(fd);process.exit(r.pid===Number(process.argv[1])&&r.version===process.argv[2]?0:1);}catch{process.exit(1);}' "$pid" "$("$node_bin" -p 'require("./package.json").version')";then ready=true;break;fi
  sleep 1
done
$ready||{ echo 'Монитор не подтвердил готовность';false; }
[[ ! -e $old ]] || rm -rf "$old"
trap - ERR
echo "Установка завершена. Журнал: sudo journalctl -u $service -f"
