#!/usr/bin/env bash
# Создаёт отдельный кластер PostgreSQL с доступом только через loopback.
# URI возвращается в stdout для установщика, весь служебный вывод — в stderr.
set -euo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset PGHOST PGHOSTADDR PGPORT PGUSER PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS PGPASSWORD PGPASSFILE PGSSLMODE PGAPPNAME
[[ $EUID -eq 0 ]] || { echo 'Для установки PostgreSQL нужны права sudo.' >&2;exit 1; }
command -v apt-get >/dev/null || { echo 'Автоустановка PostgreSQL поддерживается в Ubuntu/Debian. Для других систем укажите URI вручную.' >&2;exit 1; }

postgres_version(){
  local binary version
  for binary in /usr/lib/postgresql/*/bin/postgres;do
    [[ -x $binary ]]||continue
    version=${binary#/usr/lib/postgresql/};version=${version%%/*}
    [[ $version =~ ^[0-9]+$ && $version -ge 10 ]] && printf '%s\n' "$version"
  done | sort -V | tail -n 1
}
version=$(postgres_version || true)
if [[ -z $version ]] || ! command -v pg_createcluster >/dev/null || ! command -v psql >/dev/null || ! command -v openssl >/dev/null;then
  echo 'Устанавливаем PostgreSQL из системного репозитория APT...' >&2
  apt-get update >&2
  DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql postgresql-client openssl >&2
  version=$(postgres_version || true)
fi
[[ -n $version ]] || { echo 'Не найден установленный PostgreSQL 10+.' >&2;exit 1; }
# Уникальный кластер не изменяет существующие базы или правила других инстансов.
cluster="sshmon$(openssl rand -hex 5)"
echo 'Создаём отдельный локальный кластер PostgreSQL...' >&2
pg_createcluster --start --start-conf=auto --pgoption=listen_addresses=127.0.0.1 --pgoption=password_encryption=scram-sha-256 "$version" "$cluster" -- --auth-local=peer --auth-host=scram-sha-256 >&2
port=$(pg_lsclusters --no-header | awk -v v="$version" -v c="$cluster" '$1==v && $2==c && $4 ~ /^online/ {print $3}')
[[ $port =~ ^[0-9]+$ && $port -ge 1024 && $port -le 65535 ]]||{ echo 'Не удалось определить порт нового кластера.' >&2;exit 1; }
role="ssh_monitor_$(openssl rand -hex 6)"
db="ssh_monitor_$(openssl rand -hex 6)"
password=$(openssl rand -hex 32)
[[ $role =~ ^[a-z0-9_]+$ && $db =~ ^[a-z0-9_]+$ && $password =~ ^[a-f0-9]{64}$ ]]||exit 1
# Пароль не является аргументом процесса. Отключаем журналирование SQL только в этой сессии.
if ! {
  printf "SET log_statement = 'none';\nSET log_min_error_statement = 'panic';\nSET password_encryption = 'scram-sha-256';\n"
  printf "CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '%s';\n" "$role" "$password"
  printf "CREATE DATABASE %s OWNER %s;\nREVOKE ALL ON DATABASE %s FROM PUBLIC;\n" "$db" "$role" "$db"
} | runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -h /var/run/postgresql -p "$port" -U postgres -d postgres >/dev/null 2>&1;then
  echo 'Не удалось создать пользователя и базу. Новый кластер сохранён для диагностики; существующие данные не изменены.' >&2;exit 1
fi
# Проверяем пароль и TCP-доступ, прежде чем передавать настройки приложению.
if ! PGPASSWORD="$password" PGSSLMODE=disable PGCONNECT_TIMEOUT=5 psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$port" -U "$role" -d "$db" -c 'SELECT 1' >/dev/null 2>&1;then
  echo 'Не удалось подключиться к новой локальной БД.' >&2;exit 1
fi
# Отдельная закрытая копия URI на случай отмены мастера после создания кластера.
recovery=/var/lib/ssh-telegram-monitor-postgres
install -d -o root -g root -m 0700 "$recovery"
umask 077
printf 'DATABASE_TYPE=postgres\nDATABASE_LOCAL=true\nDATABASE_URL=postgresql://%s:%s@127.0.0.1:%s/%s?sslmode=disable\n' "$role" "$password" "$port" "$db" > "$recovery/$cluster.env"
# Включаем автозапуск только нового экземпляра, не меняя режим других кластеров.
systemctl add-wants multi-user.target "postgresql@$version-$cluster.service" >&2
echo "Локальный PostgreSQL готов: кластер $version/$cluster, порт $port. Резерв настроек: $recovery/$cluster.env" >&2
printf 'postgresql://%s:%s@127.0.0.1:%s/%s?sslmode=disable\n' "$role" "$password" "$port" "$db"
unset password
