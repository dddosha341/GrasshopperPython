# Автоматические тесты

## Описание

Каталог [`kuznyechik/tests/`](../../kuznyechik/tests/) содержит проверки корректности арифметики поля, линейного слоя, соответствия официальному тестовому вектору шифра и работы режимов с дополнением. Тесты рассчитаны на запуск через **pytest** или прямой вызов **`python path/to/test_*.py`** (в некоторых файлах есть блок **`if __name__ == "__main__"`**).

Для импорта пакета **`kuznyechik`** в пути добавляется родительский каталог репозитория (**`sys.path.insert`** в каждом файле тестов).

## Архитектура / контекст

| Файл | Зависимости от кода |
|------|---------------------|
| [`test_gf28.py`](../../kuznyechik/tests/test_gf28.py) | [`gf28.mul`](../../kuznyechik/gf28.py), `GF28_MOD`, `gf_mul_table` |
| [`test_l_transform.py`](../../kuznyechik/tests/test_l_transform.py) | [`l_transform`](../../kuznyechik/l_transform.py) |
| [`test_gost_vector.py`](../../kuznyechik/tests/test_gost_vector.py) | [`Kuznyechik`](../../kuznyechik/kuznyechik.py) |
| [`test_modes.py`](../../kuznyechik/tests/test_modes.py) | `Kuznyechik`, функции из [`modes`](../../kuznyechik/modes.py) |

---

## test_gf28.py

### Название проверок

- **`test_mul_zero`** — нулевой множитель даёт 0.
- **`test_mul_one`** — нейтральный элемент 1 для выборочных и всех пар с 1.
- **`test_mul_consistency`** — для **всех** `a,b ∈ {0,…,255}` выполняется **`mul(a,b,GF28_MOD) == gf_mul_table(a,b)`**.
- **`test_mul_inverse`** — для каждого ненулевого `a` возведение в степень 254 даёт обратный: **`gf_mul_table(a, inv) == 1`**.

### Алгоритм (идея тестов)

Полная проверка таблицы умножения против эталонной функции — **256²** сравнений; проверка обратных — **255** циклов по 254 умножениям.

### Входные / выходные данные

Тесты не принимают аргументов; при ошибке выбрасывается **`AssertionError`**.

### Сложность

**`test_mul_consistency`**: O(256²). **Замечания:** на медленных машинах может занимать заметное время; при отладке можно временно сузить диапазон (не в коммите без пометки).

---

## test_l_transform.py

### `test_l_inverse_roundtrip`

**Вход:** `block = bytearray(range(16))`.

**Шаги:** `l_transform_reference` → `l_inverse_transform_reference`.

**Ожидание:** блок совпадает с копией до преобразования.

### `test_matrix_same_as_reference`

**Вход:** тот же шаблон байт.

**Шаги:** копии `ref` и `mat`; на одной — эталон L, на другой — матричный L.

**Ожидание:** байтовое равенство результатов.

### `test_matrix_inverse_roundtrip`

**Вход:** циклический шаблон байт.

**Шаги:** `l_transform_matrix` → `l_inverse_transform_matrix`.

**Ожидание:** восстановление исходного блока.

### `test_r_example_rfc`

**Вход:** вектор из RFC в hex **`00000000000000000000000000000100`**.

**Шаги:** один вызов **`r_transform`**.

**Ожидание:** hex **`94000000000000000000000000000001`**.

### Сложность

O(1) на тест относительно размера блока.

### Замечания

Табличная реализация **M_i** явно в тестах не сравнивается с эталоном; эквивалентность следует из конструкции в [`l_transform._build_mi_tables`](../../kuznyechik/l_transform.py) и может быть добавлена отдельным тестом при необходимости.

---

## test_gost_vector.py

### `test_encrypt_decrypt`

**Вход:**

- ключ 32 байта из фиксированного hex;
- открытый блок 16 байт из hex;
- ожидаемый шифротекст из hex.

**Шаги:**

1. **`Kuznyechik(key, use_matrix_l=False)`**.
2. **`encrypt_block`** — сравнение с ожидаемым шифротекстом.
3. **`decrypt_block`** — сравнение с открытым блоком.

### `test_matrix_encrypt`

Те же данные с **`use_matrix_l=True`** для проверки матричного пути.

### Замечания

Вариант **`use_mi_tables=True`** в этом файле **не тестируется**; для полного покрытия трёх backend L имеет смысл добавить третий тест по тому же вектору.

---

## test_modes.py

### `test_pad_unpad`

**Вход:** длины 0, 1, 15, 16, 17, 32 байт строки **`b"x" * length`**.

**Шаги:** `pad_procedure1` → проверка кратности 16 → `unpad_procedure1` → сравнение с исходными байтами.

### Режимные round-trip

Для фиксированных **`KEY`** и **`IV`** (hex в файле):

| Тест | Режим | Примечание |
|------|-------|------------|
| `test_ecb_roundtrip` | ECB | `pad=True` / `unpad=True` |
| `test_cbc_roundtrip` | CBC | с IV |
| `test_ofb_roundtrip` | OFB | |
| `test_cfb_roundtrip` | CFB | |
| `test_ctr_roundtrip` | CTR | `ctr_encrypt` возвращает `(ct, iv)`; decrypt с тем же iv |

**Вход / выход:** короткие строки `bytes`; ожидание — побайтовое равенство после encrypt/decrypt.

### Сложность

O(число блоков) для каждого round-trip, пренебрежимо мало на тестовых длинах.

---

## Пример работы (запуск)

Из корня репозитория (с установленным Python):

```text
python -m pytest kuznyechik/tests/ -v
```

или по отдельности:

```text
python kuznyechik/tests/test_gost_vector.py
```

## Сложность всего набора

Доминирует **`test_mul_consistency`** (O(256²)); остальное константно или линейно по малому объёму данных.

## Замечания

- Файл **[`tests/__init__.py`](../../kuznyechik/tests/__init__.py)** пустой — маркер пакета для pytest.
- Интеграционные тесты **CLI** и **multiprocessing ECB** в репозитории отсутствуют.
- См. обзор связи тестов с модулями в [overview.md](overview.md).
