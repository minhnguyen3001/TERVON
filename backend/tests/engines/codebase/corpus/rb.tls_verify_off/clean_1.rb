# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def fetch(params)
    http = Net::HTTP.new(params[:host], 443)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http.get('/')
  end
end
