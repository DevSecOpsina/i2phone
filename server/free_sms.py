"""Submit one outgoing SMS using only Textbelt's public free quota."""
from http.client import HTTPException
import json
import re
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import urlopen


def submit(phone, body):
    if not isinstance(phone, str) or not re.fullmatch(r"\+[1-9][0-9]{1,14}", phone):
        return False, "Enter an international number starting with +."
    if not isinstance(body, str) or not body.strip() or len(body) > 160:
        return False, "Enter a message of up to 160 characters."
    try:
        data = urlencode(dict(phone=phone, message=body, key="textbelt", sender="i2phone")).encode()
        with urlopen("https://textbelt.com/text", data=data, timeout=10) as response:
            reply = json.loads(response.read(8192))
        if isinstance(reply, dict) and reply.get("success") is True:
            return True, "Accepted by Textbelt."
        if isinstance(reply, dict) and reply.get("success") is False:
            return False, str(reply.get("error") or "Message declined by Textbelt.")[:240]
    except HTTPError as exc:
        if exc.code == 429:
            return False, "Textbelt's free quota is exhausted."
    except (HTTPException, OSError, ValueError):
        pass
    return False, "SMS status unknown. Check with the recipient before resending."
