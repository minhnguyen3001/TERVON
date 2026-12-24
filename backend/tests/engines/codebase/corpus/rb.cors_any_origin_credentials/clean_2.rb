# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def headers(response)
    response.set_header('Access-Control-Allow-Origin', ALLOWED_ORIGIN)
    response.set_header('Access-Control-Allow-Credentials', 'true')
  end
end
