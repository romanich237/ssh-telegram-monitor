#!/usr/bin/env bash
# Обновление только из официального репозитория и только на более новую версию.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
repo=https://github.com/romanich237/ssh-telegram-monitor.git
current_dir=$PWD
pm=false;automatic=false;check=false
for a in "$@";do case "$a" in --pm2)pm=true;;--auto)automatic=true;;--check)check=true;;*)echo "Использование: $0 [--pm2] [--auto] [--check]";exit 1;;esac;done
node_bin="${SSH_MONITOR_NODE:-}"
if [[ -z $node_bin ]];then if [[ -x /opt/ssh-telegram-node/bin/node ]];then node_bin=/opt/ssh-telegram-node/bin/node;else node_bin="$(command -v node || true)";fi;fi
[[ -x $node_bin ]]||{ echo 'Node.js не найден';exit 1; }
if $pm;then
  [[ $EUID -ne 0 ]]||{ echo 'PM2-обновление запускайте от обычного пользователя';exit 1; }
  env_file="$PWD/.env"
  lock="$PWD/.update.lock"
else
  [[ $EUID -eq 0 ]]||{ echo 'Запустите через sudo';exit 1; }
  env_file=/etc/ssh-telegram-monitor.env
  lock=/run/lock/ssh-telegram-monitor-update.lock
fi
exec 9>"$lock";flock -n 9||{ echo 'Обновление уже выполняется';exit 0; }
read -r enabled interval allow_pam database < <("$node_bin" scripts/updater-settings.js "$env_file")
if $automatic && [[ $enabled != true ]];then exit 0;fi
if ! $pm && $automatic && [[ $allow_pam != true ]] && [[ -f /etc/pam.d/sshd ]] && grep -Eq '^[[:space:]]*[^#[:space:]].*ssh-telegram-monitor' /etc/pam.d/sshd;then echo 'Автообновление пропущено: активен PAM. Требуется явное разрешение AUTO_UPDATE_ALLOW_PAM.';exit 0;fi
current=$("$node_bin" -p 'require("./package.json").version')
[[ $current =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]||{ echo 'Некорректная текущая версия';exit 1; }
checked_file="$current_dir/.update-checked"
if $automatic && ! $check;then
  # Проверка SHA без скачивания репозитория.
  head_line=$(GIT_TERMINAL_PROMPT=0 timeout 30s git ls-remote --exit-code "$repo" refs/heads/master)
  read -r remote_head remote_ref <<<"$head_line"
  [[ $remote_head =~ ^[0-9a-f]{40}$ && $remote_ref == refs/heads/master ]]||{ echo 'Не удалось определить версию GitHub';exit 1; }
  if [[ -f $checked_file ]] && read -r checked_version checked_head < "$checked_file" && [[ $checked_version == "$current" && $checked_head == "$remote_head" ]];then exit 0;fi
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Не используем токены или пользовательские URL/ветки из конфигурации.
GIT_TERMINAL_PROMPT=0 git clone --quiet --depth=1 --branch master "$repo" "$work/repo"
remote=$(cd "$work/repo";"$node_bin" -p 'require("./package.json").version')
[[ $remote =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]||{ echo 'Некорректная версия GitHub';exit 1; }
echo "Текущая версия: $current; GitHub: $remote"
if ! "$node_bin" --input-type=module -e 'const [a,b]=process.argv.slice(1).map(v=>v.split(".").map(Number));for(let i=0;i<3;i++){if(b[i]!==a[i])process.exit(b[i]>a[i]?0:1);}process.exit(1);' "$current" "$remote";then
  if $automatic && ! $check;then
    checked_head=$(git -C "$work/repo" rev-parse HEAD)
    [[ $checked_head =~ ^[0-9a-f]{40}$ ]]||exit 1
    (umask 077; tmp=$(mktemp "$current_dir/.update-checked.XXXXXX.tmp");printf '%s %s\n' "$current" "$checked_head" > "$tmp";mv -f "$tmp" "$checked_file")
  fi
  echo 'Новой версии нет';exit 0
fi
if $check;then echo 'Доступно обновление';exit 0;fi
if ! $pm;then
  # Установщик проверяет конфигурацию/тесты, сохраняет состояние и откатывает неудачную установку.
  (cd "$work/repo";bash install.sh --non-interactive)
  echo "Обновление до $remote завершено."
  exit
fi
# PM2: только собственная чистая копия master. Не трогаем незакоммиченные изменения.
[[ $(git branch --show-current) == master ]]||{ echo 'Для автообновления PM2 нужна ветка master';exit 1; }
origin=$(git remote get-url origin)
case "$origin" in "$repo"|https://github.com/romanich237/ssh-telegram-monitor|git@github.com:romanich237/ssh-telegram-monitor.git) ;;*)echo 'Неожиданный origin';exit 1;;esac
[[ -z $(git status --porcelain --untracked-files=normal) ]]||{ echo 'Рабочая копия содержит изменения; автообновление пропущено';exit 1; }
old=$(git rev-parse HEAD)
# Получаем именно проверяемый коммит; ff-only не переписывает ветку.
git fetch --quiet "$repo" master
next=$(git rev-parse FETCH_HEAD)
[[ $next == "$(git -C "$work/repo" rev-parse HEAD)" ]]||{ echo 'GitHub изменился во время проверки, повторите позже';exit 1; }
git merge-base --is-ancestor "$old" "$next"||{ echo 'Обновление не fast-forward';exit 1; }
# Тестируем временную копию до изменения рабочего дерева.
(cd "$work/repo";"$node_bin" --test scripts/verify.js)
npm_install(){
  if [[ $database == postgres ]];then
    PATH="$(dirname "$node_bin"):$PATH" npm ci --include=optional --ignore-scripts --no-audit --no-fund
    "$node_bin" --input-type=module -e 'await import("pg")'
  fi
}
rollback(){
  code=$?;trap - ERR
  if [[ $(git rev-parse HEAD) == "$next" && -z $(git status --porcelain --untracked-files=normal) ]];then
    git reset --keep "$old" && npm_install && pm2 restart ssh-telegram-monitor --update-env||echo 'Автоматический откат PM2 не удался'
  else echo 'Автооткат остановлен: рабочая копия изменилась';fi
  exit "$code"
}
trap rollback ERR
git merge --ff-only "$next"
npm_install
"$node_bin" scripts/check-database.js
pm2 restart ssh-telegram-monitor --update-env
sleep 5
pm2 jlist | "$node_bin" --input-type=module -e 'let s="";for await(const c of process.stdin)s+=c;const p=JSON.parse(s).find(x=>x.name==="ssh-telegram-monitor");if(p?.pm2_env?.status!=="online"||Date.now()-p.pm2_env.pm_uptime<4000)process.exit(1)'
trap - ERR
echo "Обновление до $remote завершено."
