#!/usr/bin/env bash

# Мастер полного профиля. PAM и правила Fail2Ban меняются отдельно.
configure_full() {
  local file=$1 current_mode jail blocking=false auto_block=false disconnect=false twofa=false
  local choice whitelist managed services token='' ipinfo_mode location=true existing
  local -a token_env=()
  full_get() { "$node_bin" scripts/setup-env.js get "$file" "$1"; }
  full_yes() {
    local prompt=$1 default=${2:-false} answer hint='y/N'
    [[ $default != true && $default != 1 ]] || hint='Y/n'
    while true;do
      read -rp "$prompt [$hint]: " answer || return 1
      case "$answer" in y|Y) return 0;; n|N) return 1;; '') [[ $hint == Y/n ]];return $?;; *) echo 'Введите y (да) или n (нет).' >&2;; esac
    done
  }
  current_mode=$(full_get MODE)
  [[ $current_mode != agent ]] || { echo 'Агент не поддерживает управление пользователями и Telegram 2FA. Используйте standalone или hub.';return 1; }
  echo
  echo 'Настройка всех функций'
  echo 'Включаем управление пользователями, мониторинг SSH, sudo/SFTP, системные оповещения и ежедневные отчёты.'

  managed=$(full_get MANAGED_USERS)
  read -rp "Существующие пользователи для управления (через запятую; Enter — сохранить): " choice
  managed=${choice:-$managed}
  if [[ -n $managed ]];then echo 'Доступ к перечисленным учётным записям будет предоставлен владельцу бота.';fi

  jail=$(full_get FAIL2BAN_JAIL);jail=${jail:-sshd}
  whitelist=$(full_get WHITELIST_IPS)
  if [[ $jail =~ ^[A-Za-z0-9_-]+$ ]] && command -v fail2ban-client >/dev/null && fail2ban-client status "$jail" >/dev/null 2>&1;then
    blocking=true
    echo "Fail2Ban: jail $jail работает. Ручные блокировки включены."
    existing=$(full_get AUTO_BLOCK)
    echo 'Перед автоматической блокировкой проверьте свои доверенные адреса и ignoreip в Fail2Ban.'
    if full_yes 'Включить автоблокировку SSH-атак?' "$existing";then
      if [[ -n ${SSH_CONNECTION:-} ]];then echo "IP текущего SSH-подключения: ${SSH_CONNECTION%% *}";fi
      read -rp "Доверенные IP/CIDR (через запятую) [$whitelist]: " choice
      whitelist=${choice:-$whitelist}
      [[ -n $whitelist ]] || { echo 'Укажите доверенный IP/CIDR до включения автоблокировки.';return 1; }
      auto_block=true
    fi
    existing=$(full_get DISCONNECT_ON_BLOCK)
    if full_yes 'Завершать активные сессии заблокированных IP?' "$existing";then disconnect=true;fi
  else
    echo "Fail2Ban: jail $jail недоступен. Блокировки пока отключены; настройте jail и повторите мастер."
  fi

  existing=$(full_get 2FA_ENABLED)
  echo 'Telegram 2FA требует отдельной настройки PAM и резервной SSH-сессии.'
  if full_yes 'Подготовить Telegram 2FA? (PAM не изменяется установщиком)' "$existing";then
    twofa=true
  fi

  services=$(full_get MONITOR_SERVICES);services=${services:-ssh.service}
  if [[ $blocking == true && ",${services}," != *,fail2ban.service,* ]];then services="$services,fail2ban.service";fi
  read -rp "Отслеживаемые systemd-службы [$services]: " choice
  services=${choice:-$services}

  if [[ $(full_get IPINFO_HAS_TOKEN) == true ]];then
    read -rsp 'Токен IPinfo (Enter — сохранить, - — отключить): ' token;echo
    if [[ $token == '-' ]];then token_env=(SETUP_FULL_IPINFO_TOKEN=);elif [[ -n $token ]];then token_env=("SETUP_FULL_IPINFO_TOKEN=$token");fi
  else
    read -rsp 'Токен IPinfo (Enter — не использовать): ' token;echo
    [[ $token != '-' ]] || token=''
    token_env=("SETUP_FULL_IPINFO_TOKEN=$token")
  fi
  if [[ -n $token && $token != '-' ]] || { [[ ${#token_env[@]} -eq 0 ]] && [[ $(full_get IPINFO_HAS_TOKEN) == true ]]; };then
    ipinfo_mode=$(full_get IPINFO_MODE);ipinfo_mode=${ipinfo_mode:-lite}
    read -rp "Тариф IPinfo (lite/core/legacy) [$ipinfo_mode]: " choice
    ipinfo_mode=${choice:-$ipinfo_mode}
    case "$ipinfo_mode" in lite|core|legacy);; *) echo 'Выберите lite, core или legacy.';return 1;;esac
    existing=$(full_get IPINFO_SHOW_LOCATION);existing=${existing:-true}
    if ! full_yes 'Определять страну и локацию по IP?' "$existing";then location=false;fi
  else
    ipinfo_mode=$(full_get IPINFO_MODE);ipinfo_mode=${ipinfo_mode:-lite}
    location=$(full_get IPINFO_SHOW_LOCATION);location=${location:-true}
  fi

  # Секрет передаётся дочернему процессу через окружение, не в аргументах.
  (
    for choice in "${token_env[@]}";do export "$choice";done
    export SETUP_FULL_BLOCKING="$blocking" SETUP_FULL_AUTO_BLOCK="$auto_block" SETUP_FULL_DISCONNECT="$disconnect"
    export SETUP_FULL_2FA="$twofa" SETUP_FULL_WHITELIST="$whitelist" SETUP_FULL_USERS="$managed" SETUP_FULL_SERVICES="$services"
    export SETUP_FULL_IPINFO_MODE="$ipinfo_mode" SETUP_FULL_LOCATION="$location"
    "$node_bin" scripts/setup-env.js full "$file"
  )
  unset token token_env
  echo 'Профиль сохранён. База данных и автообновление настраиваются далее.'
}
