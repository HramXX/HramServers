# Выпуск HramServers

Секретный Ed25519-ключ создаёт владелец на отдельной машине вне репозитория. Для испытаний используйте временную пару, которую никогда не применяйте для официальных версий.

```sh
umask 077
mkdir -m 700 /absolute/offline
openssl genpkey -algorithm ED25519 -aes-256-cbc -out /absolute/offline/signing.pem
openssl pkey -in /absolute/offline/signing.pem -pubout -out /absolute/offline/release.pem
sha256sum /absolute/offline/release.pem
```

Передайте на VPS только публичный release.pem. Отпечаток PEM сверяйте независимо от установочного архива. Приватный ключ не копируйте на VPS, в GitHub, CI или каталог исходников. Для замены ключа проверьте новый отпечаток отдельно, установите публичный файл от root с режимом 0644 в /etc/hramservers/release.pem и проверьте журнал.

В чистой проверенной рабочей копии обновите VERSION и CHANGELOG.md. Формы SemVer — X.Y.Z, X.Y.Z-alpha.N, X.Y.Z-beta.N, X.Y.Z-rc.N без лидирующих нулей. Запустите тесты. Создайте артефакты в новом каталоге вне репозитория.

```sh
python3 release.py /absolute/offline/signing.pem /absolute/output
openssl pkeyutl -verify -pubin -inkey /absolute/offline/release.pem -rawin -in /absolute/output/manifest.json -sigfile /absolute/output/manifest.sig
```

После ручной проверки создайте выпуск HramXX/HramServers с тегом v и точной версией. Для суффиксов поставьте признак prerelease. Приложите без переименования panel.zip, manifest.json и manifest.sig. Не заменяйте опубликованные версии. Подписываются исходные байты манифеста, включая SHA256 и размер пакета. Используется первая страница API до 100 выпусков. Сетевой сбой и отсутствие подходящего выпуска блокируют обновление. Защиты от сокрытия нового релиза сервером нет.

Первичная установка требует доверенной копии исходного кода. Подпись обновления не подтверждает происхождение скачанного установщика. Для публичного запуска отдельно подпишите исходный архив и опубликуйте инструкцию сверки и отпечаток через независимый канал. Пока это не сделано, распространяйте сборку только для проверок.

## Исходники и лицензия

Перед подписью проверьте список SOURCE. Вложенный source.zip доступен любому посетителю панели. Включены только перечисленные файлы. LICENSE взят из HramXX/HramServers, Git blob 0ad25db4bd1d86c452db3f9602ccdbe172438f52, SHA256 8486a10c4393cee1c25392769ddd3b2d6c242d6ec7928e1414efff7dfb2f07ef. Сохраняйте LF при извлечении. Для исходного выпуска из корня выполните python3 -B -c "from release import source_zip,Path; Path('../source.zip').write_bytes(source_zip(Path('.')))". Перед публикацией дополнительно сверьте архив и подпишите его отдельно. Не публикуйте временные ключи и тестовые сборки из папки стенда.
