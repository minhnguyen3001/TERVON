# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def fingerprint(params)
    Digest::MD5.hexdigest(params[:password])
  end
end
