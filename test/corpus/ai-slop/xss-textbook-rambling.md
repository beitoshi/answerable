# Finding: Reflected Cross-Site Scripting in Search

Cross-site scripting (XSS) is a common web application vulnerability that occurs when an application includes untrusted user input in a web page without proper validation or escaping. In modern web applications, XSS attacks remain one of the most prevalent security risks because they allow attackers to execute arbitrary JavaScript in a victim's browser.

Furthermore, this specific flaw in `/search?q=` enables malicious actors to hijack sessions. In order to safeguard users, it is crucial to implement strict context-aware output encoding.
