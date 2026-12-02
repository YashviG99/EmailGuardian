from io import BytesIO

def extract_qr_urls(image_bytes: bytes)->dict:
    try:
        import cv2
        import numpy as np
        from PIL import Image
    except ImportError:return {"available":False,"reason":"Install requirements-optional.txt (OpenCV + Pillow) to enable QR analysis."}
    try:
        Image.MAX_IMAGE_PIXELS=40_000_000
        with Image.open(BytesIO(image_bytes)) as image:
            width,height=image.size
            if width>8000 or height>8000 or width*height>40_000_000:return {"available":False,"reason":"Image dimensions exceed the QR analysis safety limit."}
            image.verify()
        with Image.open(BytesIO(image_bytes)) as image:
            rgb=np.asarray(image.convert("RGB"))
        bgr=cv2.cvtColor(rgb,cv2.COLOR_RGB2BGR)
        detector=cv2.QRCodeDetector();decoded,points,_=detector.detectAndDecode(bgr)
        values=[decoded] if decoded else []
        return {"available":True,"decoded_values":values,"urls":[x for x in values if x.lower().startswith(("http://","https://"))],"note":"Decoded QR content is analyzed as untrusted text. No URL is opened."}
    except Exception as exc:return {"available":False,"reason":f"Image could not be safely decoded: {type(exc).__name__}"}
