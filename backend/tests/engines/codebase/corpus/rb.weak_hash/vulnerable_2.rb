# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def sign(params)
    OpenSSL::Digest::SHA1.hexdigest(params[:body])
  end
end
