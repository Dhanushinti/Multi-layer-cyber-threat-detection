import re, io, os, base64
from PIL import Image

_URL_RE = re.compile(r'https?://[^\s<>"{}|\\^`\[\]\'(),;]+', re.I)

# ─── QR ─────────────────────────────────────────────────────
def _decode_img(img_bytes):
    texts = []
    try:
        img = Image.open(io.BytesIO(img_bytes)).convert('RGB')
        try:
            from pyzbar.pyzbar import decode
            for d in decode(img): texts.append(d.data.decode('utf-8','replace'))
        except Exception:
            import cv2, numpy as np
            cv = cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)
            decoded_text, points, _ = cv2.QRCodeDetector().detectAndDecode(cv)
            if points is not None and decoded_text:
                texts.append(decoded_text)
    except Exception: pass
    return texts

def decode_qr(path: str):
    with open(path,'rb') as f: data=f.read()
    texts = _decode_img(data)
    urls  = []
    for t in texts:
        urls += (_URL_RE.findall(t) if not t.startswith('http') else [t])
    return {'ok': bool(texts), 'texts': texts, 'urls': list(set(urls))}

# ─── Documents ──────────────────────────────────────────────
def parse_doc(path: str):
    ext = os.path.splitext(path)[1].lower()
    if ext == '.pdf':      return _pdf(path)
    if ext in ('.docx','.doc'): return _docx(path)
    if ext in ('.xlsx','.xls'): return _xlsx(path)
    if ext == '.txt':      return _txt(path)
    if ext in ('.html','.htm'): return _html(path)
    return {'ok':False,'urls':[],'meta':{},'preview':'','error':'Unsupported'}

def _pdf(path):
    urls=[]; meta={}
    try:
        import PyPDF2
        with open(path,'rb') as f:
            pdf_bytes = f.read()
        r = PyPDF2.PdfReader(io.BytesIO(pdf_bytes))
        meta = {k:str(v) for k,v in (r.metadata or {}).items()}
        for value in meta.values():
            urls += _URL_RE.findall(value)

        try:
            root = r.trailer.get('/Root', {})
            if hasattr(root, 'get_object'):
                root = root.get_object()
            open_action = root.get('/OpenAction')
            if hasattr(open_action, 'get_object'):
                open_action = open_action.get_object()
            if isinstance(open_action, dict):
                uri = open_action.get('/URI')
                if uri:
                    urls.append(str(uri))
        except Exception:
            pass

        for pg in r.pages[:20]:
            t = pg.extract_text() or ''
            urls += _URL_RE.findall(t)
            try:
                for a in (pg.get('/Annots') or []):
                    o=a.get_object()
                    if o.get('/A',{}).get('/URI'): urls.append(str(o['/A']['/URI']))
            except: pass
    except Exception as e: return {'ok':False,'urls':[],'meta':{},'preview':'','error':str(e)}
    return {'ok':True,'urls':list(set(urls)),'meta':meta,'preview':'','error':None}

def _docx(path):
    urls=[]
    try:
        from docx import Document
        doc=Document(path)
        for p in doc.paragraphs: urls+=_URL_RE.findall(p.text)
        for rel in doc.part.rels.values():
            if 'hyperlink' in rel.reltype: urls.append(rel.target_ref)
    except Exception as e: return {'ok':False,'urls':[],'meta':{},'preview':'','error':str(e)}
    return {'ok':True,'urls':list(set(urls)),'meta':{},'preview':'','error':None}

def _xlsx(path):
    urls=[]
    try:
        import openpyxl
        wb=openpyxl.load_workbook(path,read_only=True,data_only=True)
        for ws in wb:
            for row in ws.iter_rows(max_row=500):
                for cell in row:
                    if isinstance(cell.value,str): urls+=_URL_RE.findall(cell.value)
                    if hasattr(cell,'hyperlink') and cell.hyperlink: urls.append(cell.hyperlink.target)
    except Exception as e: return {'ok':False,'urls':[],'meta':{},'preview':'','error':str(e)}
    return {'ok':True,'urls':list(set(urls)),'meta':{},'preview':'','error':None}

def _txt(path):
    try:
        with open(path,'r',errors='replace') as f: txt=f.read()
        return {'ok':True,'urls':list(set(_URL_RE.findall(txt))),'meta':{},'preview':txt[:400],'error':None}
    except Exception as e: return {'ok':False,'urls':[],'meta':{},'preview':'','error':str(e)}

def _html(path):
    try:
        from bs4 import BeautifulSoup
        with open(path,'r',errors='replace') as f: soup=BeautifulSoup(f.read(),'lxml')
        urls=[t['href'] for t in soup.find_all(href=True)]
        urls+=[t['src'] for t in soup.find_all(src=True)]
        urls=[u for u in set(urls) if u.startswith('http')]
        return {'ok':True,'urls':urls,'meta':{},'preview':'','error':None}
    except Exception as e: return {'ok':False,'urls':[],'meta':{},'preview':'','error':str(e)}
