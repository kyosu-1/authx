# 図のソース

- シーケンス図は記事中に Mermaid で直接書く。
- アーキテクチャ図は Excalidraw で描き、このディレクトリに `.excalidraw`（編集用のソース）を置く。

## Excalidraw 図の追加・更新手順

1. https://excalidraw.com を開き、メニューの「Open」でこのディレクトリの `.excalidraw` を開く（新規なら白紙から描く）。
2. 編集したら「Save to...」で `.excalidraw` を上書き保存する。
3. 「Export image」で **SVG**、**Background をオフ**、**Dark mode をオフ** にして `site/public/diagrams/<同じ名前>.svg` に保存する。
4. 記事で使う:

   ```mdx
   import Diagram from '../../../components/Diagram.astro';

   <Diagram name="architecture" alt="図の説明" caption="キャプション" />
   ```

ダークテーマでは CSS で色を反転して表示するので、SVG はライト配色の 1 枚だけでよい。

## 現在のファイル

| ソース | 書き出し済み SVG | 使っている記事 |
|---|---|---|
| `architecture.excalidraw` | 未（書き出し待ち。現在は Mermaid の図で代替） | `intro/terms.mdx` |
