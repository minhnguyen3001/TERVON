# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def read(request)
    data = request.body.read
    Marshal.restore(data)
  end
end
