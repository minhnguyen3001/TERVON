# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def digest(params)
    OpenSSL::Digest.new('md5').hexdigest(params[:body])
  end
end
