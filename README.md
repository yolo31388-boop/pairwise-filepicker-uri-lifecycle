# pairwise-filepicker-uri-lifecycle

## 领域

应用开发

## 主题

跨端文件选择器授权与类型嗅探

## 说明

URI 按授权令牌续期、选择按回调序号保序、类型按内容嗅探。

## 目录

- `cross/__init__.py`
- `cross/fileuri.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_fileuri.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。
