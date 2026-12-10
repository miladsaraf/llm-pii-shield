from llm_pii_shield import Shield
text = "Hi, I am Ayse (ayse@example.de). Refund to DE89 3704 0044 0532 0130 00, call +49 30 1234567."
safe, mapping = Shield().redact(text)
print(safe)                       # what the model sees
print(Shield.restore(safe, mapping))   # what you get back
