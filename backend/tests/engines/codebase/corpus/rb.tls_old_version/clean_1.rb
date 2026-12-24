# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def context(params)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.ssl_version = :TLSv1_2
    ctx
  end
end
