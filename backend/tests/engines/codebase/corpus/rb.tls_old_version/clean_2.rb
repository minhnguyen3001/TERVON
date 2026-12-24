# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def context(params)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
    ctx
  end
end
