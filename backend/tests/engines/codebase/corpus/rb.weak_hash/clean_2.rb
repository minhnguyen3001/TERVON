# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def sign(params)
    OpenSSL::Digest::SHA256.hexdigest(params[:body])
  end
end
