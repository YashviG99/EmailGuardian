"""Convert a labelled MBOX file into normalized CSV without opening links/attachments."""
import argparse,csv,mailbox
from email import policy

def body_of(msg):
    parts=[]
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type()=="text/plain" and not part.get_filename():
                try:parts.append(str(part.get_content()))
                except Exception:pass
    else:
        try:parts=[str(msg.get_content())]
        except Exception:parts=[]
    return "\n".join(parts)
def main():
 p=argparse.ArgumentParser();p.add_argument("mbox");p.add_argument("--label",required=True,choices=["legitimate","phishing","spam","bec"]);p.add_argument("--output",required=True);p.add_argument("--campaign-id",default="");a=p.parse_args()
 with open(a.output,"w",newline="",encoding="utf-8") as f:
  w=csv.DictWriter(f,fieldnames=["label","subject","body","sender","reply_to","campaign_id","timestamp"]);w.writeheader()
  for msg in mailbox.mbox(a.mbox):
   w.writerow({"label":a.label,"subject":str(msg.get("Subject","")),"body":body_of(msg),"sender":str(msg.get("From","")),"reply_to":str(msg.get("Reply-To","")),"campaign_id":a.campaign_id or str(msg.get("References",msg.get("In-Reply-To",""))),"timestamp":str(msg.get("Date",""))})
if __name__=="__main__":main()
