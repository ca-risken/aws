# CloudSploitのアップグレード手順

CloudSploitのバージョン固定方法を以下に示します。
ポイントは、CloudSploit自体のバージョン管理（コミットHash）と依存ライブラリのバージョン管理（lockファイル）です。

※ CloudSploitはJavascriptで動きますが、OSS側でlockファイルを管理してないためRISKEN側で動作確認済みのバージョンを管理・使用します。

1. アップデートしたいバージョンをメモする
https://github.com/aquasecurity/cloudsploit

2. ローカルでyarn.lockを生成する(`/tmp` ディレクトリで作業)
```shell
git clone https://github.com/aquasecurity/cloudsploit.git /tmp/cloudsploit
cd /tmp/cloudsploit
git checkout ${CLOUDSPLOIT_COMMIT_HASH}
yarn install
ls yarn.lock
```

3. Dockerfileを修正する（ `CLOUDSPLOIT_COMMIT_HASH` を更新）
4. yarn.lockをコピーする
5. コンテナをビルドして動作確認

動作確認ができたらコミットしてください。

## 提供終了サービスの除外

Elastic Transcoder専用の`pipelineDataEncrypted`と`jobOutputsEncrypted`は、既存の`ignorePlugin`設定で実行対象から除外します。
本リポジトリの標準設定に加え、k8sリポジトリのlocal_template・stg・prdのAWS設定にも同じ除外を追加してください。

`patches/remove-elastic-transcoder-from-kms.patch`をビルド時に適用し、`kmsDefaultKeyUsage`からElastic TranscoderのAPI依存と評価処理だけを削除しています。
EBS・RDS・S3などのKMSチェックは継続します。
ビルド中に`test/kms-default-key-usage.js`でこれらの検出とカスタマー管理キーの正常判定を確認します。

CloudSploitの固定コミットを更新する際は、パッチの適用と上記テストが成功することも確認してください。
