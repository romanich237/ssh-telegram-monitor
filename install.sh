#!/usr/bin/env bash
# Установка без изменения PAM, sshd_config и межсетевого экрана.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
if [[ $EUID -ne 0 ]]; then echo "Запустите через sudo: sudo bash install.sh [--privileged]"; exit 1; fi
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != "--privileged" ) ]]; then
  echo "Использование: sudo bash install.sh [--privileged]"; exit 1
fi
command -v systemctl >/dev/null && command -v journalctl >/dev/null || { echo "Требуется Linux с systemd/journald"; exit 1; }
node_bin="$(command -v node || true)"
if [[ -z "$node_bin" ]] || ! "$node_bin" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 22 ? 0 : 1)'; then
  echo "Установите Node.js 22 или новее и повторите запуск."; exit 1
fi
[[ "$node_bin" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "Некорректный путь к Node.js"; exit 1; }
getent group systemd-journal >/dev/null || { echo "Не найдена группа systemd-journal"; exit 1; }
for unit in telegram-ui-manager telegram-callback-handler ssh-failed-monitor telegram-action-handler; do
  if systemctl is-active --quiet "$unit.service"; then
    echo "Обнаружена служба v3: $unit. Выполните миграцию по README."; exit 1
  fi
done
if [[ -f /etc/pam.d/sshd ]] && grep -Eq '^[[:space:]]*[^#[:space:]].*(ssh_2fa_check|ssh_login_notify|ssh_pam_2fa)' /etc/pam.d/sshd; then
  echo "Обнаружены старые PAM-обработчики. Сначала выполните безопасную миграцию по README."; exit 1
fi

environment=/etc/ssh-telegram-monitor.env
if [[ ! -e "$environment" ]]; then
  if [[ -f .env ]]; then
    install -m 0600 -o root -g root .env "$environment"
  else
    install -m 0600 -o root -g root .env.example "$environment"
    echo "Заполните настройки: sudoedit $environment"
    echo "Затем повторите команду установки."; exit 0
  fi
fi
run_user=ssh-monitor
run_group=ssh-monitor
if [[ ${1:-} == --privileged ]]; then
  run_user=root
  run_group=root
else
  if ! id "$run_user" >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --shell "$(command -v nologin)" "$run_user"
  fi
  if [[ $(id -u "$run_user") -ge 1000 || $(id -u "$run_user") -eq 0 ]]; then
    echo "Имя ssh-monitor занято обычным пользователем"; exit 1
  fi
  run_group="$(id -gn "$run_user")"
fi
chown root:"$run_group" "$environment"
chmod 0640 "$environment"
install -d -o root -g root -m 0755 /opt/ssh-telegram-monitor /opt/ssh-telegram-monitor/src
for source in src/*.js; do install -o root -g root -m 0644 "$source" /opt/ssh-telegram-monitor/src/; done
install -o root -g root -m 0644 package.json /opt/ssh-telegram-monitor/
ENV_FILE="$environment" STATE_DIR=/var/lib/ssh-telegram-monitor "$node_bin" --input-type=module -e 'import {loadConfig} from "/opt/ssh-telegram-monitor/src/config.js"; const c=loadConfig(); if (process.argv[1] !== "root" && (c.systemAdmin || c.blocking || c.twoFA)) throw new Error("Для включённых функций необходимо --privileged");' "$run_user"
sed -e "s|@RUN_USER@|$run_user|g" -e "s|@RUN_GROUP@|$run_group|g" -e "s|@NODE@|$node_bin|g" systemd/ssh-telegram-monitor.service > /etc/systemd/system/ssh-telegram-monitor.service
chmod 0644 /etc/systemd/system/ssh-telegram-monitor.service
systemctl daemon-reload
systemctl enable ssh-telegram-monitor.service
systemctl restart ssh-telegram-monitor.service
echo "Установка завершена. Отправьте боту /start."
echo "Журнал: sudo journalctl -u ssh-telegram-monitor -f"
