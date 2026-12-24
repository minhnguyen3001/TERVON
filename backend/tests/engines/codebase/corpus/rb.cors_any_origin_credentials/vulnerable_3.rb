# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def headers(headers)
    headers['Access-Control-Allow-Origin'] = '*'
    headers['Access-Control-Allow-Credentials'] = 'true'
  end
end
