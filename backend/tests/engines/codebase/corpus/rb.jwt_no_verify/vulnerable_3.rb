# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def issue(params)
    JWT.encode({ sub: params[:id] }, nil, 'none')
  end
end
