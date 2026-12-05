"""Bounded, formula-safe exports; no raw SQL or secrets added."""
from io import BytesIO
from xml.sax.saxutils import escape

def cell(value):
    s='' if value is None else str(value)
    s=''.join(c for c in s if c in '\t\n\r' or ord(c)>=32)
    return "'"+s if s.lstrip().startswith(('=','+','-','@')) or s.startswith(('\t','\r','\n')) else s

def xlsx(columns, rows):
    from openpyxl import Workbook
    wb=Workbook(write_only=True); ws=wb.create_sheet('Audit report')
    ws.append([cell(c) for c in columns])
    for row in rows: ws.append([cell(x)[:32767] for x in row])
    output=BytesIO(); wb.save(output); return output.getvalue()

def pdf(columns, rows, title='DataManOne audit report'):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import landscape,A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, LongTable, TableStyle, Paragraph, Spacer
    output=BytesIO(); doc=SimpleDocTemplate(output,pagesize=landscape(A4),leftMargin=26,rightMargin=26,topMargin=24,bottomMargin=24)
    style=ParagraphStyle('Cell',fontName='Helvetica',fontSize=7,leading=9,splitLongWords=True)
    def p(x): return Paragraph(escape(cell(x)[:500]),style)
    table=LongTable([[p(x) for x in columns]]+[[p(x) for x in r] for r in rows],colWidths=[doc.width/len(columns)]*len(columns),repeatRows=1)
    table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#dbeafe')),('GRID',(0,0),(-1,-1),.25,colors.HexColor('#cbd5e1')),('VALIGN',(0,0),(-1,-1),'TOP'),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#f8fafc')])]))
    doc.build([Paragraph(escape(title),getSampleStyleSheet()['Title']),Spacer(1,10),table]); return output.getvalue()
