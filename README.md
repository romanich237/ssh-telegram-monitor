<div align="center">

# 🔐 SSH Telegram Monitor

**Мониторинг SSH и безопасности Linux-серверов через Telegram**

Уведомления о входах, контроль серверов и защита доступа.<br>
JavaScript · Без Python и Docker

[![Версия](https://img.shields.io/badge/version-4.3.4-2563eb?style=flat-square)](package.json)
[![Node.js](https://img.shields.io/badge/Node.js-22.13%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![Linux](https://img.shields.io/badge/Linux-Ubuntu%20%2F%20Debian-FCC624?style=flat-square&logo=linux&logoColor=black)](https://www.kernel.org/)
[![Звёзды](https://img.shields.io/github/stars/romanich237/ssh-telegram-monitor?style=flat-square&logo=github&color=gold)](https://github.com/romanich237/ssh-telegram-monitor/stargazers)

[Возможности](#возможности) • [Установка](#установка) • [Настройки](#настройки) • [Команды](#команды) • [Обновление](#обновление)

</div>

---

## Возможности

- Уведомления об успешных и неудачных SSH-входах, завершении сессий и новых IP, странах или ключах.
- Telegram 2FA через PAM, управление пользователями, SSH-ключами и блокировками Fail2Ban.
- Мониторинг изменений SSH-конфигурации, прав пользователей, CPU, RAM, диска, служб и обновлений безопасности.
- Статистика по серверам, IP, странам и провайдерам, графики и экспорт CSV.
- Несколько серверов с одним ботом, роли администраторов и наблюдателей, темы Telegram.
- SQLite или PostgreSQL, повторная доставка уведомлений, автообновление с GitHub.

### Пример уведомления

```text
🟢 Успешная SSH-авторизация
Сервер: my-server
Пользователь: root
IP: 203.0.113.42
Метод: publickey
Время: 01.01.2027, 12:00:00 UTC
```

## Установка

Требуется Linux с OpenSSH и systemd/journald. Для Ubuntu и Debian установщик может установить системные зависимости и Node.js 22.13+.

1. Создайте бота через [@BotFather](https://t.me/BotFather) и отправьте ему `/start`.
2. Выполните команды:

```bash
git clone https://github.com/romanich237/ssh-telegram-monitor.git
cd ssh-telegram-monitor
sudo bash install.sh --setup
```

В мастере укажите токен бота, личный Telegram ID, базу данных и параметры автообновления. Для расширенной настройки выберите **5. Все функции** (или `sudo bash install.sh --all-features`). Для получения личного ID можно использовать `node scripts/get-telegram-chat-id.js` после заполнения токена в `.env`.

Обычная установка не меняет PAM, конфигурацию SSH и брандмауэр.

<details>
<summary>Установка через PM2</summary>

PM2 и Node.js должны быть установлены заранее. Запустите от обычного пользователя:

```bash
sudo usermod -aG systemd-journal "$USER"
```

Войдите в систему заново и выполните:

```bash
bash install.sh --pm2 --setup
pm2 startup
```

Для автозапуска выполните команду, которую напечатает PM2. Не запускайте одновременно systemd и PM2 с одним токеном.

</details>

## База данных

| Вариант | Описание |
| --- | --- |
| SQLite | Локальная база без дополнительных зависимостей |
| PostgreSQL | Neon, Supabase или существующий сервер PostgreSQL |
| Локальный PostgreSQL | Автоматическая установка БД на Ubuntu/Debian |

Для автоматической установки PostgreSQL также доступна команда:

```bash
sudo bash install.sh --local-postgres
```

При первом подключении к пустой PostgreSQL данные SQLite переносятся автоматически. Подробнее: [настройка базы и миграция](docs/configuration.md#выбор-базы-данных).

## Настройки

Конфигурация systemd: `/etc/ssh-telegram-monitor.env`. Для PM2 — `.env` в каталоге проекта. Все параметры описаны в [`.env.example`](.env.example).

```dotenv
BOT_TOKEN=
TELEGRAM_CHAT_ID=
IPINFO_TOKEN=
IPINFO_SHOW_LOCATION=true

RETENTION_DAYS=30
ALERT_CPU_PERCENT=90
ALERT_MEMORY_PERCENT=90
ALERT_DISK_PERCENT=90
MONITOR_SERVICES=ssh.service
AUTO_UPDATE_ENABLED=false
AUTO_UPDATE_INTERVAL_SECONDS=60
```

Пустой токен IPinfo отключает интеграцию. Для определения страны необходимо включить отображение локации. История хранится до 30 дней по умолчанию, не более 10 000 событий.

Расширенные настройки: [Fail2Ban](docs/configuration.md#fail2ban), [Telegram 2FA](docs/configuration.md#двухфакторная-аутентификация-pam), [несколько серверов](docs/configuration.md#несколько-серверов), [мониторинг](docs/configuration.md#уведомления-безопасности-и-мониторинг-сервера).

> При настройке PAM и блокировок оставьте резервный доступ к серверу. 2FA требует отдельной настройки и запуска службы с root-правами.

## Команды

| Команда | Назначение |
| --- | --- |
| `/menu` | Панель управления |
| `/status` | Состояние сервера |
| `/sessions` | SSH-сессии |
| `/history` | История событий |
| `/stats` | Статистика |
| `/statscsv` | Экспорт статистики |
| `/servers` | Список серверов |
| `/users` | Пользователи |
| `/blocks` | Блокировки |
| `/security` | Настройки безопасности |

[Все команды и права доступа](docs/configuration.md#команды-telegram)

## Обновление

Для systemd:

```bash
sudo /opt/ssh-telegram-monitor/update.sh
```

Для PM2 (из каталога проекта):

```bash
bash update.sh --pm2
```

Автообновление можно включить в мастере установки. Оно отключено по умолчанию; после включения проверка выполняется каждые 60 секунд по умолчанию. При использовании нескольких серверов сначала обновите хаб, затем агентов.

[Автообновление, резервные копии, откат и переход с Python-версии](docs/configuration.md#обновление-и-откат)

## Диагностика

```bash
sudo systemctl status ssh-telegram-monitor
sudo journalctl -u ssh-telegram-monitor -f
```

Для PM2: `pm2 logs ssh-telegram-monitor`.

[Подробная документация](docs/configuration.md) · [Сообщить об ошибке](https://github.com/romanich237/ssh-telegram-monitor/issues)

## Лицензия

MIT. Основано на [SSH Telegram Monitor](https://github.com/SHLOMO77018/ssh-telegram-monitor). Авторские права оригинального проекта сохранены.

---

<div align="center">

### ⭐ Понравился проект?

**Поставьте звезду на [GitHub](https://github.com/romanich237/ssh-telegram-monitor) — это поможет развитию проекта!**

</div>
