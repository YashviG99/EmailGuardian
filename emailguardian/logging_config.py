import json,logging,os,sys
class JsonFormatter(logging.Formatter):
    def format(self,record):
        payload={"timestamp":self.formatTime(record,"%Y-%m-%dT%H:%M:%S"),"level":record.levelname,"logger":record.name,"message":record.getMessage()}
        if hasattr(record,"request_id"):payload["request_id"]=record.request_id
        if hasattr(record,"method"):payload["method"]=record.method
        if hasattr(record,"path"):payload["path"]=record.path
        if hasattr(record,"status_code"):payload["status_code"]=record.status_code
        if hasattr(record,"duration_ms"):payload["duration_ms"]=record.duration_ms
        if record.exc_info:payload["exception"]=self.formatException(record.exc_info)
        return json.dumps(payload,ensure_ascii=False)
def configure_logging():
    handler=logging.StreamHandler(sys.stdout);handler.setFormatter(JsonFormatter())
    root=logging.getLogger();root.handlers.clear();root.addHandler(handler);root.setLevel(os.getenv("LOG_LEVEL","INFO").upper())
