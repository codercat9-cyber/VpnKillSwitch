# Git и GitHub — документация для VpnKillSwitch

## 1. Что попадает в репозиторий, а что игнорируется

Настроено в [`.gitignore`](.gitignore):

- **Игнорируются (не попадут в Git):**
  - `push_to_github.ps1`, `.env*`, `*.local.ps1` — чтобы твой GitHub-токен случайно не улетел в публичный репозиторий;
  - `*.orig`, `*.bak`, `*.log`, `*.tmp` — бэкапы и временные файлы (включая `vpn_proxy_daemon.exe.orig`);
  - `src/ui/bin/`, `src/ui/obj/`, `.vs/` — артефакты сборки .NET;
  - `src/*.o`, `src/asmtest.exe`, `src/vpn_proxy_daemon.exe`, `src/VpnKillUI.exe` — промежуточные файлы сборки из `src/`.
- **Попадают в репозиторий:**
  - все исходники (`src/*.c`, `src/*.h`, `src/*.s`, `src/ui/*`), батники сборки (`build.bat`, `build_ui.bat`), установщик (`setup.ps1`, `uninstall.ps1`, `Установить.bat`, `Удалить.bat`), `README.md`, `GIT_GUIDE.md`;
  - готовые бинарники в корне (`VpnKillUI.exe`, `vpn_proxy_daemon.exe`, `*_cor3.dll`) — пока оставлены включёнными, чтобы репозиторий можно было скачать и сразу запустить. Если захочешь выкладывать их только через **GitHub Releases**, просто раскомментируй `*.exe` и `*.dll` в `.gitignore`.

---

## 2. Как получить токен GitHub (PAT)

1. Зайди на GitHub → **Settings** (настройки аккаунта, не репозитория) → **Developer settings** (в самом низу слева).
2. Выбери **Personal access tokens**:
   - **Fine-grained tokens** (рекомендуется):
     - нажми **Generate new token**;
     - выбери **Repository access** → **Only select repositories** → укажи свой репозиторий `VpnKillSwitch`;
     - в **Permissions → Repository permissions** поставь **Contents: Read and write**;
     - нажми **Generate token** и скопируй его (начинается с `github_pat_...`).
   - **Tokens (classic)** (проще, но шире права):
     - нажми **Generate new token (classic)**;
     - поставь галку **`repo`**;
     - скопируй токен (начинается с `ghp_...`).

> **Важно:** токен показывается один раз. Если потеряешь — перевыпусти новый. Если случайно засветил токен в логе или коммите — сразу нажми **Revoke** (отозвать) в настройках GitHub.

---

## 3. Первый пуш через `push_to_github.ps1` (полный автомат)

Заранее создавать репозиторий на сайте **не нужно** — скрипт сделает всё сам:

1. Запусти скрипт из корня проекта в PowerShell:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\push_to_github.ps1
   ```
2. Если токен не вписан в начало файла (`$GitHubToken`), скрипт выведет прямо в терминал готовую ссылку для создания токена:
   - `https://github.com/settings/tokens/new?scopes=repo&description=VpnKillSwitch` (Classic PAT с уже выбранным `repo` — достаточно нажать **Generate token**).
   - Либо впиши токен заранее в переменную `$GitHubToken` внутри `push_to_github.ps1`.
3. Вставь токен в терминал (ввод скрыт).
4. Скрипт через GitHub API сам:
   - определит твой логин;
   - спросит имя репозитория (по умолчанию `VpnKillSwitch`) и приватность (`y/N`);
   - создаст репозиторий на GitHub (если его ещё нет);
   - настроит локальный `git init`, `user.name` / `user.email` (из твоего профиля GitHub), `origin`, сделает коммит и запушит ветку `main`.

> **Важно для Fine-grained токенов:** чтобы скрипт мог сам создать новый репозиторий, в **Account permissions** токена нужно включить **Administration: Read and write** (либо использовать Classic PAT со scope `repo`).

### Как скрипт защищает токен

- Файл `push_to_github.ps1` добавлен в `.gitignore`, поэтому `git add` его не подхватит.
- Скрипт **не сохраняет** токен в `.git/config` — в качестве `origin` записывается чистый URL `https://github.com/USER/REPO.git`, а авторизация передаётся на лету через `http.extraHeader` (`Authorization: Basic ...`) только на время команды `git push`.

---

## 4. Как обновлять репозиторий дальше

После первого пуша скрипт больше не нужен — достаточно обычных команд (если нужно пушить по тому же токену, просто запускай `push_to_github.ps1` снова — он сам сделает `git add`, `commit` и `push`):

```powershell
# Посмотреть, что изменилось
git status

# Добавить все изменения (с учётом .gitignore)
git add -A

# Сделать коммит
git commit -m "Описание изменений"

# Отправить на GitHub
git push origin main
```

Если ветка на GitHub называется `master`, а не `main`, поменяй `$Branch = "main"` в `push_to_github.ps1`.
