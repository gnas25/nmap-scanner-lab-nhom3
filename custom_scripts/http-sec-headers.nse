local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"

description = [[
Kiem tra su ton tai cua cac HTTP Security Headers co ban tren may chu Web
(X-Frame-Options, Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options).
]]

author = "Nhom 3 - Hoc vien Ky thuat Mat ma (AT210421)"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.http

action = function(host, port)
  local resp = http.head(host, port, "/")
  if not resp or not resp.header then
    return nil
  end
  local output = stdnse.output_table()
  local required = {
    "x-frame-options",
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options"
  }
  for _, h in ipairs(required) do
    output[h] = resp.header[h] or "THIEU (Chua cau hinh)"
  end
  return output
end
