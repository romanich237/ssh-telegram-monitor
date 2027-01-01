#!/usr/bin/env bash
# Установка и обновление с резервной копией. PAM/sshd_config/брандмауэр не изменяются.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
mode=auto; action=install; setup=false
for arg in "$@"; do
  case "$arg" in
    --privileged) mode=root ;;
    --isolated) mode=isolated ;;
    --monitor-only) mode=monitor ;;
    --setup) setup=true ;;
    --rollback) action=rollback ;;
    --uninstall) action=uninstall ;;
    --pm2) action=pm2 ;;
    *) echo "Использование: $0 [--setup] [--monitor-only|--isolated|--privileged|--pm2|--rollback|--uninstall]"; exit 1 ;;
  esac
done
if [[ $action == pm2 ]]; then
  [[ $EUID -ne 0 ]] || { echo "Для обычного PM2 используйте непривилегированного пользователя"; exit 1; }
  command -v pm2 >/dev/null || { echo "Установите PM2 отдельно: npm install -g pm2"; exit 1; }
  command -v node >/dev/null && node -e 'process.exit(process.versions.node.split(".").map(Number)[0]>22 || process.versions.node.split(".").map(Number)[0]===22 && process.versions.node.split(".").map(Number)[1]>=13 ? 0 : 1)' || { echo 'Требуется Node.js >=22.13';exit 1; }
  [[ -f .env ]] || { cp .env.example .env; chmod 0600 .env; echo 'Заполните .env и повторите запуск';exit 0; }
  node --input-type=module -e 'import {loadConfig} from "./src/config.js";loadConfig()'
  pm2 startOrRestart ecosystem.config.cjs --update-env && pm2 save
  exit
fi
[[ $EUID -eq 0 ]] || { echo "Запустите через sudo: sudo bash install.sh"; exit 1; }
command -v systemctl >/dev/null && command -v journalctl >/dev/null || { echo "Требуется Linux с systemd/journald"; exit 1; }
environment=/etc/ssh-telegram-monitor.env
target=/opt/ssh-telegram-monitor
units=/etc/systemd/system
service=ssh-telegram-monitor.service
helper=ssh-telegram-privileged.service
backup=/var/backups/ssh-telegram-monitor
pam_hook() { [[ -f /etc/pam.d/sshd ]] && grep -Eq '^[[:space:]]*[^#[:space:]].*(ssh-telegram-monitor|ssh_2fa_check|ssh_login_notify|ssh_pam_2fa)' /etc/pam.d/sshd; }
if [[ $action == uninstall ]]; then
  if pam_hook; then echo 'Сначала безопасно удалите PAM-хук и проверьте резервный SSH-доступ.';exit 1;fi
  systemctl disable --now "$service" "$helper" 2>/dev/null || true
  rm -f "$units/$service" "$units/$helper"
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
  systemctl daemon-reload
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
if $setup && [[ -t 0 ]];then
  echo 'Режим: 1 — мониторинг, 2 — изолированный помощник (без PAM), 3 — root (с PAM), 4 — PM2'
  read -rp 'Выберите режим [1]: ' answer
  case "${answer:-1}" in 1) mode=monitor;; 2) mode=isolated;;3) mode=root;;4) echo 'Запустите без sudo: bash install.sh --pm2';exit;;*)exit 1;;esac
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
node_bin="$(command -v node || true)"
if [[ -z "$node_bin" ]] || ! "$node_bin" -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||a===22&&b>=13?0:1)';then
  echo 'Требуется Node.js 22.13 или новее. Установите поддерживаемую версию Node.js и повторите запуск.';exit 1
fi
[[ $node_bin =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo 'Некорректный путь к Node.js';exit 1; }
# Не запускаем root-службу с Node.js из домашнего каталога обычного пользователя.
"$node_bin" --input-type=module -e 'import fs from "node:fs";import path from "node:path";for(let p=fs.realpathSync(process.execPath);;p=path.dirname(p)){const s=fs.statSync(p);if(s.uid!==0||s.mode&0o022)throw Error("Небезопасный путь к Node.js: "+p);if(p==="/")break;}'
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
ENV_FILE="$environment" STATE_DIR=/var/lib/ssh-telegram-monitor USE_PRIVILEGED_HELPER="$use_helper" "$node_bin" --input-type=module -e 'import {loadConfig} from "./src/config.js";const c=loadConfig();if(process.argv[1]==="monitor"&&(c.systemAdmin||c.blocking||c.twoFA))throw Error("Выберите --isolated или --privileged");if(c.twoFA&&process.argv[1]!=="root")throw Error("PAM нужен --privileged");' "$mode"
for file in src/*.js;do "$node_bin" --check "$file";done
# Код сохраняется в staging до остановки текущей службы.
stage=$(mktemp -d /opt/ssh-telegram-monitor.staging.XXXXXX)
trap 'rm -rf "$stage"' EXIT
chmod 0755 "$stage";install -d -m 0755 "$stage/src"
for file in src/*.js;do install -m 0644 "$file" "$stage/src/";done
install -m 0644 package.json "$stage/"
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
  for name in ssh-telegram-monitor ssh-telegram-privileged;do [[ ! -d "/var/lib/$name" ]] || cp -a "/var/lib/$name" "$current_backup/$name";done
  ln -sfn "$current_backup" "$backup/latest"
fi
rollback_on_failure(){
  code=$?;trap - ERR
  if [[ -n $current_backup ]];then echo 'Ошибка обновления: выполняется откат';restore_backup "$current_backup" || echo 'Автооткат не удался: проверьте службы и резервную копию';fi
  exit "$code"
}
trap rollback_on_failure ERR
chown root:"$run_group" "$environment";chmod 0640 "$environment"
old="$target.previous.$(date +%s)"
[[ ! -e $target ]] || mv "$target" "$old"
mv "$stage" "$target"
sed -e "s|@RUN_USER@|$run_user|g" -e "s|@RUN_GROUP@|$run_group|g" -e "s|@NODE@|$node_bin|g" -e "s|@HELPER@|$use_helper|g" systemd/ssh-telegram-monitor.service > "$units/$service"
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
systemctl daemon-reload
if $use_helper;then systemctl enable --now "$helper";sleep 1;systemctl is-active --quiet "$helper";fi
systemctl enable "$service";systemctl restart "$service"
sleep 3
systemctl is-active --quiet "$service"
[[ ! -e $old ]] || rm -rf "$old"
trap - ERR
echo "Установка завершена. Журнал: sudo journalctl -u $service -f"
