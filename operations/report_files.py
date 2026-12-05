"""Bounded asynchronous report writers. No formula execution or raw SQL."""
import tempfile
from datetime import date, datetime
from enterprise.reports import cell

MAX_BYTES = 32 * 1024 * 1024
MAX_ROWS = {'pdf': 100_000, 'xlsx': 500_000}


def safe_text(value, limit=32767):
    s = cell(value)
    return ''.join(c for c in s if c in '\t\n\r' or 32 <= ord(c) <= 0xD7FF or 0xE000 <= ord(c) <= 0xFFFD or 0x10000 <= ord(c) <= 0x10FFFF)[:limit]


def generate(fmt, columns, rows, *, title='DataManOne audit report', max_rows=None):
    if fmt not in MAX_ROWS or not 1 <= len(columns) <= 20:
        raise ValueError('Unsupported report format or column count')
    cap = MAX_ROWS[fmt] if max_rows is None else min(max_rows, MAX_ROWS[fmt])
    if cap < 1: raise ValueError('Invalid row budget')
    count = 0
    def checked():
        nonlocal count
        for row in rows:
            if count >= cap: raise OverflowError('Report row budget exceeded; narrow the date range')
            if len(row) != len(columns): raise ValueError('Invalid report row')
            count += 1
            yield row
    with tempfile.SpooledTemporaryFile(max_size=1024*1024, mode='w+b') as out:
        if fmt == 'xlsx':
            from openpyxl import Workbook
            wb = Workbook(write_only=True)
            ws = wb.create_sheet('Audit'); ws.append([safe_text(c) for c in columns])
            try:
                for row in checked(): ws.append([safe_text(c) for c in row])
                wb.save(out)
            finally:
                if not ws.closed: ws.close()
                # Clean up write-only XML temp files on an aborted report.
                writer = getattr(ws, '_writer', None)
                if writer is not None:
                    import os
                    if os.path.exists(writer.out): writer.cleanup()
                wb.close()
        else:
            from reportlab.pdfgen.canvas import Canvas
            from reportlab.lib.pagesizes import landscape, A4
            from reportlab.pdfbase.pdfmetrics import stringWidth
            page = landscape(A4); width, height = page
            canvas = Canvas(out, pagesize=page, pageCompression=1)
            colw = (width - 48) / len(columns); page_no = 0; y = 0
            def fit(v, size):
                s = safe_text(v, 250).replace('\n',' ').replace('\r',' ').replace('\t',' ')
                if stringWidth(s, 'Helvetica', size) <= colw - 7: return s
                while s and stringWidth(s+'...', 'Helvetica', size) > colw - 7: s=s[:-1]
                return s+'...'
            def start_page():
                nonlocal page_no, y
                page_no += 1; canvas.setFont('Helvetica-Bold', 12); canvas.drawString(24,height-30,safe_text(title,100))
                canvas.setFont('Helvetica', 8); canvas.drawString(24,22,f'Page {page_no} | Values clipped to fit; use XLSX for full cell text.')
                canvas.setFillColorRGB(.91,.94,.97); canvas.rect(24,height-62,width-48,18,fill=1,stroke=0)
                canvas.setFillColorRGB(0,0,0); canvas.setFont('Helvetica',7)
                for i,c in enumerate(columns): canvas.drawString(27+i*colw,height-56,fit(c,7))
                y=height-74
            start_page()
            for row in checked():
                if y < 37: canvas.showPage(); start_page()
                for i,c in enumerate(row): canvas.drawString(27+i*colw,y,fit(c,7))
                y-=13
            canvas.showPage(); canvas.save()
        if out.tell() > MAX_BYTES: raise OverflowError('Report exceeds artifact byte budget; narrow date range')
        out.seek(0); return out.read(MAX_BYTES+1), count
