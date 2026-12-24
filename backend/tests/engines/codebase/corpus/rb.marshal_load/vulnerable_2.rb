# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def from_cookie(cookies)
    Marshal.load(cookies[:cart])
  end
end
