"""Read a bounded, local BIFF8 asset list with the pinned xlrd wheel."""

import io
import json
import math
import resource
import struct
import sys
from pathlib import Path
from unicodedata import normalize


MAX_BYTES = 5 * 1024 * 1024
MAX_ROWS = 200
MAX_OUTPUT_BYTES = 64 * 1024
MANAGED_MAX_ROWS = 8192
MANAGED_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_COLUMNS = 64
MAX_CELL_LENGTH = 4096
OLE_HEADER = bytes.fromhex("D0CF11E0A1B11AE1")


def record_columns(data, position, length, multiple):
    if length < 4:
        raise ValueError("incomplete worksheet cell address")
    row, first = struct.unpack_from("<HH", data, position)
    last = first
    if multiple:
        if length < 12:
            raise ValueError("incomplete worksheet cell range")
        last, = struct.unpack_from("<H", data, position + length - 2)
        if last < first or length != 6 + 6 * (last - first + 1):
            raise ValueError("invalid worksheet cell range")
    if last >= MAX_COLUMNS:
        raise ValueError("worksheet cells exceed column limit")
    return row, range(first, last + 1)


def verify_records(data, start, end, formula_codes, value_codes=(), multi_value=None):
    position = start
    occupied = set()
    while position + 4 <= end:
        code, length = struct.unpack_from("<HH", data, position)
        position += 4
        if position + length > end:
            raise ValueError("incomplete BIFF record")
        if code in formula_codes or code in (0x002F, 0x0221, 0x04BC):
            raise ValueError("formula or encrypted BIFF record")
        if code == 0x01AE and data[position + 2:position + 4] != b"\x01\x04":
            raise ValueError("external workbook reference")
        if code == 0x0085 and (length < 6 or data[position + 5] != 0):
            raise ValueError("non-worksheet BIFF object")
        if code in value_codes or code == multi_value:
            row, columns = record_columns(data, position, length, code == multi_value)
            addressed = {(row, column) for column in columns}
            if occupied & addressed:
                raise ValueError("duplicate worksheet cell value")
            occupied.update(addressed)
        position += length
        if code == 0x000A:
            return
    raise ValueError("missing BIFF end-of-file record")


def serialize(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def verify_worksheets(book):
    from xlrd.biffh import XL_FORMULA_OPCODES, XL_BOOLERR, XL_LABEL, XL_LABELSST, XL_MULRK, XL_NUMBER, XL_RK, XL_RSTRING

    if book.biff_version != 80 or book.nsheets > 16 or book.nsheets != len(book._sh_abs_posn):
        raise ValueError("expected supported BIFF8 worksheets")
    names = [normalize("NFC", name).lower() for name in book.sheet_names()]
    offsets = book._sh_abs_posn
    if not all(names) or len(set(names)) != book.nsheets or len(set(offsets)) != book.nsheets:
        raise ValueError("ambiguous worksheet names or offsets")
    limit = book.base + book.stream_len
    verify_records(book.mem, book.base, limit, XL_FORMULA_OPCODES)
    value_codes = {XL_BOOLERR, XL_LABEL, XL_LABELSST, XL_NUMBER, XL_RK, XL_RSTRING}
    for offset in offsets:
        if offset < book.base or offset >= limit:
            raise ValueError("invalid worksheet offset")
        verify_records(book.mem, offset, limit, XL_FORMULA_OPCODES, value_codes, XL_MULRK)


def cell_text(cell, xlrd):
    if cell.ctype in (xlrd.XL_CELL_EMPTY, xlrd.XL_CELL_BLANK):
        return None
    if cell.ctype == xlrd.XL_CELL_TEXT:
        value = cell.value
    elif cell.ctype == xlrd.XL_CELL_BOOLEAN:
        value = "TRUE" if cell.value else "FALSE"
    elif cell.ctype == xlrd.XL_CELL_NUMBER:
        number = cell.value
        if not math.isfinite(number):
            raise ValueError("nonfinite worksheet value")
        # 保留工作簿存储的数字精度，供后续校验标识字段。
        value = str(int(number)) if number.is_integer() else repr(number)
    else:
        raise ValueError("unsupported worksheet cell value")
    if len(value) > MAX_CELL_LENGTH:
        raise ValueError("worksheet cell exceeds limits")
    return value


def read_sheet(sheet, xlrd, remaining_bytes):
    rows = []
    for row_index in range(sheet.nrows):
        cells = []
        for column, cell in enumerate(sheet.row(row_index)):
            value = cell_text(cell, xlrd)
            if value is not None:
                cells.append({"index": column, "value": value})
        if cells:
            row = {"row": row_index + 1, "cells": cells}
            remaining_bytes -= len(serialize(row))
            if remaining_bytes < 0:
                raise ValueError("workbook result exceeds limits")
            rows.append(row)
    return {"name": sheet.name, "rows": rows}, remaining_bytes


def read_sheets(data, max_rows, max_output_bytes):
    vendor = Path(__file__).with_name("xlrd-2.0.2-py2.py3-none-any.whl")
    sys.path.insert(0, str(vendor))
    import xlrd
    from xlrd.compdoc import CompDoc

    if not data.startswith(OLE_HEADER):
        raise ValueError("expected OLE compound workbook")
    log = io.StringIO()
    archive = CompDoc(data, logfile=log)
    if any(item.name.lower() in {"vba", "_vba_project_cur", "macros", "objectpool"}
           for item in archive.dirlist):
        raise ValueError("active workbook content")
    with xlrd.open_workbook(file_contents=data, logfile=log, on_demand=True, formatting_info=False, ragged_rows=True) as book:
        verify_worksheets(book)
        sheets, total, remaining_bytes = [], 0, max_output_bytes
        for sheet_index in range(book.nsheets):
            sheet = book.sheet_by_index(sheet_index)
            if sheet.ncols > MAX_COLUMNS or total + sheet.nrows > max_rows:
                raise ValueError("workbook rows or columns exceed limits")
            parsed, remaining_bytes = read_sheet(sheet, xlrd, remaining_bytes)
            total += sheet.nrows
            sheets.append(parsed)
        return {"sheets": sheets, "row_count": sum(len(sheet["rows"]) for sheet in sheets)}


def main():
    resource.setrlimit(resource.RLIMIT_AS, (384 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (5, 6))
    args = sys.argv[1:]
    if args and args != ["--managed-large-import"]:
        raise ValueError("unsupported reader mode")
    max_rows = MANAGED_MAX_ROWS if args else MAX_ROWS
    max_output_bytes = MANAGED_MAX_OUTPUT_BYTES if args else MAX_OUTPUT_BYTES
    data = sys.stdin.buffer.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise ValueError("workbook size exceeds limits")
    output = serialize(read_sheets(data, max_rows, max_output_bytes))
    if len(output) > max_output_bytes:
        raise ValueError("workbook result exceeds limits")
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(2)
